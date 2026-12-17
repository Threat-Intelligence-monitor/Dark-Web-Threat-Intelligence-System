"""Read bounded evidence slices. Source permissions and clocks are enforced before the model sees a row."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import date, datetime, time, timedelta, timezone
import re
from time import monotonic
from urllib.parse import parse_qsl, quote, urlencode, urlsplit, urlunsplit

from darkweb_collector import db, search_index
from darkweb_collector.ai_provider_settings import NATIVE_WEB_PROVIDERS
from darkweb_collector.search_schema import normalize_event_time
from darkweb_collector.telegram_monitoring import redact_text


SHANGHAI = timezone(timedelta(hours=8))
PER_SOURCE = 8
DEEP_WEB_LIMIT = 12
LABELS = {"events": "事件情报", "documents": "文档与网盘", "code": "代码监测",
          "telegram": "Telegram 频道", "web": "公网"}
_URL = re.compile(r'https?://[^\s<>"\]\)（）。，、；！？“”‘’]+', re.I)
_PRIVATE_PARAM = re.compile(r"pass|pwd|token|secret|session|signature|credential|^sig$|key|x-amz-|x-goog-", re.I)


def sanitized(value, limit=500):
    raw = redact_text(str(value or "")[:12000], limit=12000)
    raw = _URL.sub(lambda m: safe_url(m.group(0)) or "[链接已省略]", raw)
    return raw.strip()[:limit]


def text(value, limit=500):
    return " ".join(sanitized(value, limit).split())


def report_text(value):
    return re.sub(r"([\\\x60*_\[\]<>|#])", r"\\\1", text(value, 700))


def safe_url(value):
    try:
        parsed = urlsplit(str(value or "").strip()[:2048])
        if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username is not None:
            return ""
        if any(ord(c) < 33 or c in '\\<>"' for c in parsed.netloc + parsed.path):
            return ""
        query = [(k, v) for k, v in parse_qsl(parsed.query)
                 if not _PRIVATE_PARAM.search(k) and not k.lower().startswith("utm_")]
        return urlunsplit((parsed.scheme, parsed.netloc.lower(), parsed.path, urlencode(query), ""))
    except ValueError:
        return ""


def bounds(plan):
    def boundary(day, following=False):
        if not day:
            return None
        stamp = datetime.combine(date.fromisoformat(day), time.min, SHANGHAI)
        if following:
            stamp += timedelta(days=1)
        return stamp.astimezone(timezone.utc).isoformat(timespec="microseconds")
    return boundary(plan.get("start_date")), boundary(plan.get("end_date"), True)


def _query_terms(terms):
    return list(dict.fromkeys(t for value in terms if (t := text(value, 100)) and any(c.isalnum() for c in t)))[:8]


def _like(fields, terms):
    expressions, args = [], []
    for term in terms:
        pattern = "%" + term.lower().replace("!", "!!").replace("%", "!%").replace("_", "!_") + "%"
        expressions.append("(" + " OR ".join("LOWER(COALESCE(" + field + ",'')) LIKE ? ESCAPE '!'" for field in fields) + ")")
        args.extend([pattern] * len(fields))
    return "(" + " OR ".join(expressions) + ")" if expressions else "1=1", args


def _json_text(connection, column, key):
    # Only fixed application field names reach this SQL. The bounded projection skips raw document bodies.
    if getattr(connection, "backend_name", "") != "postgresql":
        return f"json_extract(CASE WHEN json_valid({column}) THEN {column} ELSE '{{}}' END, '$.{key}')"
    if connection._raw.server_version >= 160000:
        return f"(CASE WHEN pg_input_is_valid({column}, 'jsonb') THEN {column}::jsonb END)->>'{key}'"
    return f"(NULLIF({column}, '')::json)->>'{key}'"


def _read_snapshot(connection):
    if getattr(connection, "backend_name", "") == "postgresql":
        connection.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        connection.execute("SET LOCAL statement_timeout = '20s'")
        connection.execute("SET LOCAL TIME ZONE 'UTC'")
    else:
        deadline = monotonic() + 20
        connection.set_progress_handler(lambda: int(monotonic() > deadline), 20000)
        connection.execute("PRAGMA query_only=ON")
        connection.execute("BEGIN")


def expand_local_aliases(plan, allowed):
    terms = _query_terms([plan["subject"], *plan["terms"]])
    if not terms or "code" not in allowed:
        return terms
    from darkweb_collector.code_monitoring import _watchlist_enterprise_profile
    from darkweb_collector.document_exposure import _enterprise_search_terms

    matched = []
    with db.get_db_connection() as connection:
        _read_snapshot(connection)
        literal = {t.casefold() for t in terms}
        for prefix in ("code", "exposure"):
            where, args = _like(("w.organization_name", "w.name", "w.metadata_json", "t.term"), terms)
            rows = connection.execute(
                f"SELECT DISTINCT w.id,w.name,w.organization_name,w.metadata_json FROM {prefix}_watchlists w "
                f"LEFT JOIN {prefix}_watch_terms t ON t.watchlist_id=w.id AND t.enabled=1 "
                f"AND t.term_type IN ('company_name','domain') WHERE w.enabled=1 AND {where} ORDER BY w.id LIMIT 16", args)
            for row in rows.fetchall():
                identities = connection.execute(
                    f"SELECT term,term_type,enabled FROM {prefix}_watch_terms WHERE watchlist_id=? AND enabled=1 "
                    "AND term_type IN ('company_name','domain') ORDER BY id", (row["id"],)).fetchall()
                profile = _watchlist_enterprise_profile(dict(row), [dict(item) for item in identities])
                aliases = [t["term"] for t in _enterprise_search_terms(profile)]
                if literal.intersection(name.casefold() for name in [*aliases, row["name"], row["organization_name"]]):
                    matched.extend(aliases)
    return _query_terms([*terms, *matched])


def _clock_conditions(column, start, end, *, convert=lambda v: v):
    conditions, args = [], []
    for value, op in ((start, ">="), (end, "<")):
        if value:
            conditions.append(f"{column} {op} {convert('?')}")
            args.append(value)
    return conditions, args


def _clock_sql(connection, column):
    if getattr(connection, "backend_name", "") != "postgresql":
        return f"julianday({column})"
    if column == "?":
        return "?::timestamptz"
    if connection._raw.server_version >= 160000:
        return f"CASE WHEN pg_input_is_valid({column}, 'timestamptz') THEN {column}::timestamptz END"
    return f"datetime({column})"


def _item(source, record_id, title, excerpt, url, detail, published, collected, label, verification, *, excerpt_limit=500):
    return {"source": source, "kind": "web" if source == "web" else "local", "record_id": str(record_id),
            "source_label": text(label, 100), "title": text(title, 180) or "未命名记录",
            "excerpt": text(excerpt, excerpt_limit), "url": safe_url(url), "detail_url": detail,
            "published_at": _display_time(published), "collected_at": _display_time(collected),
            "verification": text(verification, 120)}


def _display_time(raw):
    if not raw:
        return ""
    stamp = normalize_event_time(raw)
    if stamp and not re.search(r"T\d|\d:\d", str(raw)):
        return stamp[:10]
    return stamp


def _events(connection, plan, terms, allowed):
    from darkweb_collector.normalized_intelligence import _normalize_forum_timestamp
    kinds = sorted(set(plan["event_types"]).intersection(allowed))
    if not kinds:
        return [], False
    indexed = search_index.keyword_index_ready(connection)
    clock = "report_time" if plan["time_basis"] == "collected" else "disclosure_sort_time"
    window = bounds(plan)
    where_time, params_time = _clock_conditions(clock, *window)
    if where_time and clock == "disclosure_sort_time":
        observed, observed_args = _clock_conditions("report_time", *window)
        where_time = ["((" + " AND ".join(where_time) + ") OR (COALESCE(disclosure_sort_time,'')='' AND "
                      + " AND ".join(observed) + "))"]
        params_time.extend(observed_args)
    filters = (" AND ".join([f"event_type IN ({','.join('?' for _ in kinds)})", *where_time]), [*kinds, *params_time])
    ids, capped = set(), False
    for term in terms or [""]:
        search = " ".join(term.replace("%", " ").replace("_", " ").split())
        if term and not search:
            continue
        if indexed and search:
            where, args, _ = search_index.indexed_search_filter(connection, search, filters)
            table = "intelligence_search_documents"
        else:
            where, args = db._normalized_intelligence_filters(query=search, extra=filters)
            table = "normalized_intelligence_events"
        candidates = f"SELECT event_id,disclosure_sort_time,report_time FROM {table}{where}"
        if clock == "disclosure_sort_time":
            # Older normalized rows copied fetched_at into disclosure_time when the forum supplied no date.
            # Rank those supplemental candidates after actual source dates, before the per-term limit.
            has_pub = _json_text(connection, "f.raw_json", "published_at_utc")
            has_stamp = _json_text(connection, "f.raw_json", "timestamp")
            query = f"""SELECT c.event_id FROM ({candidates}) c JOIN normalized_intelligence_events n
                ON n.event_id=c.event_id LEFT JOIN forum_details f ON n.raw_source_type='forum_details'
                AND c.disclosure_sort_time=c.report_time AND f.id=n.source_record_id
                ORDER BY CASE WHEN COALESCE(c.disclosure_sort_time,'')='' THEN 2
                  WHEN n.raw_source_type='forum_details' AND c.disclosure_sort_time=c.report_time
                  AND COALESCE(NULLIF({has_pub},''),NULLIF({has_stamp},''),NULLIF(TRIM(f.timestamps),'')) IS NULL THEN 1 ELSE 0 END,
                  c.disclosure_sort_time DESC,c.event_id DESC LIMIT ?"""
        else:
            query = f"SELECT event_id FROM ({candidates}) c ORDER BY report_time DESC,event_id DESC LIMIT ?"
        rows = connection.execute(query, (*args, PER_SOURCE * 2 + 1)).fetchall()
        capped |= len(rows) > PER_SOURCE * 2
        ids.update(row[0] for row in rows[:PER_SOURCE * 2])
    if not ids:
        return [], capped
    marks = ",".join("?" for _ in ids)
    pub = _json_text(connection, "f.raw_json", "published_at_utc")
    raw_stamp = _json_text(connection, "f.raw_json", "timestamp")
    updated = _json_text(connection, "n.event_metadata_json", "updated_time")
    rows = connection.execute(f"""SELECT n.event_id,n.event_type,n.raw_source_type,n.source_site_name,n.title,n.source_url,
        n.disclosure_time,n.disclosure_sort_time,n.report_time,SUBSTR(n.detail_text,1,1400) AS body,
        n.victim,n.attacker,n.category,{updated} AS updated_time,f.id AS forum_id,f.timestamps,f.fetched_at,
        {pub} AS source_published,{raw_stamp} AS source_timestamp
        FROM normalized_intelligence_events n LEFT JOIN forum_details f
        ON n.raw_source_type='forum_details' AND f.id=n.source_record_id
        WHERE n.event_id IN ({marks}) ORDER BY n.{clock} DESC,n.event_id DESC""", tuple(sorted(ids))).fetchall()
    result = []
    routes = {"ransomware": "ransomware", "data_leak": "data-leak", "vulnerability": "vulnerability-alerts"}
    for row in rows:
        published = row["disclosure_time"]
        if row["raw_source_type"] == "forum_details":
            if row["forum_id"] is not None:
                published = row["source_published"] or _normalize_forum_timestamp(
                    row["source_site_name"], row["source_timestamp"] or row["timestamps"], collected_at_utc=row["fetched_at"])
            elif row["report_time"] == row["disclosure_sort_time"]:
                published = ""
        event_id = quote(row["event_id"], safe="")
        detail = ("/" + routes[row["event_type"]] + "/" + event_id if "detail:" + row["event_type"] in allowed
                  else "/event/" + event_id + "?module=intelligence_search")
        item = _item("events", row["event_id"], row["title"],
                     row["body"] or " · ".join(filter(None, (row["victim"], row["attacker"], row["category"]))),
                     row["source_url"], detail, published, row["fetched_at"] or row["updated_time"],
                     row["source_site_name"], "来源记录，需独立核验")
        item["event_type"] = row["event_type"]
        result.append(item)
    return result, capped


def _other_local(connection, source, plan, terms):
    start, end = bounds(plan)
    def clock(field):
        return _clock_sql(connection, field)

    known_first = ""
    if source == "documents":
        fields = ("w.organization_name", "h.title", "h.canonical_url", "h.matched_terms_json")
        table = "document_hits h JOIN exposure_watchlists w ON w.id=h.watchlist_id LEFT JOIN document_hit_snapshots s ON s.id=h.last_snapshot_id"
        projection = ("h.id,h.title,h.platform,h.platform_type,h.canonical_url AS url,h.disclosure_time AS published,"
                      "h.first_seen_at AS collected,h.review_status,SUBSTR(s.preview_text,1,1000) AS excerpt")
        time_col = clock("h.first_seen_at") if plan["time_basis"] == "collected" else (
            f"COALESCE({clock('h.disclosure_time')},{clock('h.first_seen_at')})")
        if (start or end) and plan["time_basis"] == "published":
            known_first = f"CASE WHEN {clock('h.disclosure_time')} IS NULL THEN 1 ELSE 0 END,"
        extra = "h.review_status<>'false_positive'"
    elif source == "code":
        fields = ("w.organization_name", "h.repository_name", "h.file_path", "h.matched_term")
        table = "code_hits h JOIN code_watchlists w ON w.id=h.watchlist_id LEFT JOIN code_hit_snapshots s ON s.id=h.last_snapshot_id"
        projection = ("h.id,h.repository_name,h.file_path,h.platform,h.file_url AS url,'' AS published,"
                      "h.first_seen_at AS collected,h.review_status,SUBSTR(s.masked_fragment,1,900) AS excerpt,h.sensitive_type")
        time_col = clock("h.first_seen_at")
        extra = ("h.review_status<>'false_positive' AND COALESCE(" + _json_text(connection, "h.raw_json", "display_bucket") +
                 ",'')<>'suppressed' AND LOWER(COALESCE(CAST(" + _json_text(connection, "h.raw_json", "list_excluded") +
                 " AS TEXT),'')) NOT IN ('true','1') AND LOWER(COALESCE(CAST(" + _json_text(connection, "h.raw_json", "suppressed") +
                 " AS TEXT),'')) NOT IN ('true','1')")
    else:
        raise ValueError("不支持的本地监测来源")
    where, args = _like(fields, terms)
    windows, window_args = _clock_conditions(time_col, start, end, convert=clock)
    condition = " AND ".join([where, extra, *windows])
    rows = connection.execute(f"SELECT {projection} FROM {table} WHERE {condition} "
                              f"ORDER BY {known_first}{time_col} DESC,h.id DESC LIMIT ?", (*args, *window_args, PER_SOURCE + 1)).fetchall()
    result = []
    for row in rows:
        record = quote(str(row["id"]), safe="")
        verification = {"confirmed": "人工确认的监测命中，泄露归属仍需核对", "corroborated": "人工已佐证",
                        "unconfirmed": "人工尚未确认"}.get(row["review_status"], "待核验")
        if source == "code":
            detail = "/document-exposure/code-monitoring/detail/" + record
            title = row["repository_name"] + " / " + row["file_path"]
            excerpt = row["excerpt"] or row["sensitive_type"]
        else:
            family = "netdisk_aggregator" if row["platform_type"] == "netdisk_share" else "document_library"
            detail, title, excerpt = f"/document-exposure/detail/{family}/{record}", row["title"], row["excerpt"]
        result.append(_item(source, row["id"], title, excerpt, row["url"], detail, row["published"], row["collected"],
                            LABELS[source] + " · " + row["platform"], verification))
    return result, len(rows) > PER_SOURCE


def _telegram(connection, plan, terms):
    from darkweb_collector.telegram_search import search_telegram_evidence
    start, end = bounds(plan)
    result, seen = [], set()
    for term in terms or [""]:
        for row in search_telegram_evidence(connection, query=term, since=start, until=end,
                                            time_basis=plan["time_basis"], limit=PER_SOURCE + 1):
            key = row.get("dedup_key") or row["id"]
            if key in seen:
                continue
            seen.add(key)
            detail = "/social-monitoring?platform=telegram&message=" + quote(str(row["id"]), safe="")
            item = _item("telegram", row["id"], row["title"], row["excerpt"], row["url"], detail, row["published_at"],
                         row["collected_at"], "Telegram · " + row["source_title"],
                         "图片 OCR 命中，待核验" if row["search_match"] == "ocr" else "频道消息，待核验")
            item["search_match"] = row["search_match"]
            result.append(item)
    return result, False


_PROFILE_EXCERPT_LIMIT = 1000
_PROFILE_SOURCE_LABELS = {"text": "网页正文摘录", "highlight": "搜索结果摘录", "search_summary": "搜索服务摘要", "summary": "模型联网摘要"}
_PROFILE_OPERATIONAL = re.compile(
    r"```|(?:目标清单|目标列表|攻击命令|攻击步骤|利用步骤|target list|exploit commands?|exploitation steps)\s*[:：]"
    r"|(?:^|\s)(?:cmd(?:\.exe)?\s+/c\b|(?:powershell(?:\.exe)?|pwsh|curl(?:\.exe)?|wget)\s+(?:-|https?://))", re.I)


def _profile_excerpt(row, native, keys):
    groups = row.get("profile_excerpts") or {row.get("excerpt_kind", "summary"): [row["excerpt"]]}
    passages, seen = [], set()
    for kind, label in _PROFILE_SOURCE_LABELS.items():
        if not native and kind == "summary":
            label = "检索服务摘要"
        for raw in groups.get(kind, ()):
            if _PROFILE_OPERATIONAL.search(raw):
                continue
            for key in keys:
                if len(key) >= 8:
                    raw = raw.replace(key, "[已隐藏]")
            value = text(raw, 800)
            if value and value not in seen:
                seen.add(value)
                passages.append((kind, label, value))
    labels = list(dict.fromkeys(label for _, label, _ in passages))
    mixed = len(labels) > 1
    # Share the limit across attributed passages so one long excerpt cannot displace every later fact.
    remaining = _PROFILE_EXCERPT_LIMIT - len(passages) - sum(len(label) + 2 for label in labels if mixed)
    rendered = []
    previous = ""
    for i, (_, label, value) in enumerate(passages):
        share = remaining // (len(passages) - i)
        part = value
        if len(part) > share:
            prefix = value[:share - 1]
            stop = max(prefix.rfind(end) for end in "。.!?！？")
            part = (prefix[:stop + 1] if stop >= share // 2 else prefix).rstrip() + "…"
        remaining -= len(part)
        rendered.append((f"【{label}】" if mixed and previous != label else "") + part)
        previous = label
    return " ".join(rendered), list(dict.fromkeys(kind for kind, _, _ in passages))


def _web(settings, plan, *, active=None, progress=None):
    from darkweb_collector import ai_providers
    native = NATIVE_WEB_PROVIDERS.get(settings.web_provider)
    actor_profile = plan.get("answer_kind") == "actor_profile"
    investigation = plan.get("web_depth") == "deep" and bool(plan.get("search_objectives"))
    dates = {"start_date": plan["start_date"] or None, "end_date": plan["end_date"] or None}
    profile_option = {"actor_profile": True} if actor_profile else {}
    steps, failed = [], []
    if investigation:
        from darkweb_collector import ai_deep_search
        web_plan = {k:v for k,v in plan.items() if k != "_unread_publications"}
        if plan["time_basis"] == "collected":
            web_plan.update(start_date="", end_date="")
        rows, steps = ai_deep_search.research(settings, web_plan, limit=32, active=active, progress=progress)
    elif native and settings.web_provider not in ("openai", "deepseek"):
        rows, steps = ai_providers.search_vendor_web(settings, plan["web_queries"], deep=plan.get("web_depth") == "deep",
                                                    limit=DEEP_WEB_LIMIT if plan.get("web_depth") == "deep" else PER_SOURCE, **dates, **profile_option)
    elif plan.get("web_depth") == "deep":
        rows, steps = ai_providers.research_openai_web(settings, plan["web_queries"], limit=DEEP_WEB_LIMIT, **dates, **profile_option)
    elif native:
        rows = ai_providers.search_openai_web(settings, plan["web_queries"], limit=PER_SOURCE, **dates, **profile_option)
    else:
        rows = []
        for query in plan["web_queries"]:
            try:
                rows.extend(ai_providers.search_web(settings, query, limit=5, **dates))
            except Exception as exc:
                failed.append(exc)
        if failed and len(failed) == len(plan["web_queries"]):
            raise failed[0]
        if actor_profile:
            # Multiple Exa queries may return different excerpts and conflicting dates for one page.
            observed = {}
            for row in rows:
                url = ai_providers._public_page_url(row["url"])
                observed.setdefault(url, set()).add(ai_providers._source_date(row.get("published_at")))
            rows = ai_providers._research_sources(rows, len(rows), actor_profile=True)
            for row in rows:
                row["published_at"] = ai_providers._agreed_date(observed[row["url"]])
    result = []
    keys = (settings.api_key, settings.web_api_key) if actor_profile or investigation else ()
    for row in rows:
        url = ai_providers._public_page_url(row["url"], keys) if actor_profile or investigation else safe_url(row["url"])
        if not url:
            continue
        kind = row.get("excerpt_kind", "summary")
        excerpt, mixed = row["excerpt"], False
        if actor_profile:
            excerpt, kinds = _profile_excerpt(row, native, keys)
            kind, mixed = (kinds[0] if kinds else "title"), len(kinds) > 1
        verification = {"title": "仅检索标题", "summary": "检索服务摘要", "highlight": "网页摘录",
                        "text": "网页正文摘录"}.get(kind, "检索摘要")
        if native:
            verification = "模型联网摘要，需核对原文" if kind == "summary" else "仅有网页引用，正文待核验"
            if kind == "highlight":
                verification = "搜索结果摘录，需核对原文"
            elif kind == "search_summary":
                verification = "搜索服务摘要，需核对原文"
            elif kind == "text":
                verification = "来源正文摘录"
        if mixed:
            verification = "材料类型已分项标注，需核对原文"
        if native and row.get("inspected"):
            verification = "工具已查阅此页 · " + verification
        label = (f"{native} 网页搜索 · " if native else "公网 · ") + urlsplit(url).hostname
        item = _item("web", url, row["title"], excerpt, url, "", row.get("published_at"), "", label, verification,
                     excerpt_limit=_PROFILE_EXCERPT_LIMIT if actor_profile else 500)
        item["provider"] = settings.web_provider
        if investigation:
            item["excerpt_kind"] = "mixed" if mixed else kind
            for field in ("objective_ids", "lead_objective_ids", "evidence_role"):
                if field in row:
                    item[field] = row[field]
        if native:
            item["native_web"] = True
        result.append(item)
    return result, bool(failed), steps


def _read_investigation_documents(selected, plan, settings, active):
    from darkweb_collector import ai_public_documents
    prior = plan.get("_unread_publications") or []
    if not prior:
        return ai_public_documents.enrich_sources(selected, plan, settings, limit=settings.deep_search_document_limit, active=active)
    # Previously cited public documents with only summaries can hold precisely the facts a
    # follow-up is missing. Share one reading budget with new results, preserving search order.
    from itertools import zip_longest
    fresh = {safe_url(r["url"]): r for r in selected}
    reading = {}
    for pair in zip_longest(prior, selected):
        for row in pair:
            if row:
                key = safe_url(row["url"])
                reading.setdefault(key, fresh.get(key, row))
    enriched, step = ai_public_documents.enrich_sources(list(reading.values()), plan, settings,
                                                        limit=settings.deep_search_document_limit, active=active)
    by_url = {safe_url(row["url"]): row for row in enriched}
    old_read = [row for key,row in by_url.items() if key not in fresh and row.get("passages")]
    if step and old_read:
        step["baseline_documents"] = len(old_read)
    return [by_url.get(key,row) for key,row in fresh.items()] + old_read, step


def mark_web_review(coverage):
    """A search citation alone does not establish that the tool inspected an original page."""
    steps = coverage.get("research_steps") or []
    if len(steps) == 2 and not any(s.get("stage") for s in steps):
        review = steps[1]
        if (review.get("status") in {"ok", "partial"} and review.get("citations")
                and review.get("opened") == 0 and review.get("finds") == 0):
            note = "仅取得搜索引用，未取得原文开页或页内查找记录"
            original = review.get("note") or ""
            if original and original not in (note, "部分网页工具动作未完成") and note not in original:
                note = original.rstrip("。") + "。" + note
            elif note in original:
                note = original
            review.update(status="partial", note=note)
            coverage["status"] = "partial"
    return coverage


def interrupted_search(plan, evidence, coverage):
    """Explain a search that could not yield a report, independently of successful empty local reads."""
    if evidence or plan.get("mode") == "refine":
        return ""
    web = next((item for item in coverage if item["source"] == "web"), {})
    state = web.get("status")
    if state not in {"error", "partial"} and not (plan.get("web_depth") == "deep" and state in {"unavailable", "skipped"}):
        return ""
    steps = web.get("research_steps") or []
    last = next((s for s in reversed(steps) if s.get("status") in {"error", "partial"}), {})
    cause = text(last.get("note") or web.get("note"), 280).rstrip("。")
    if cause == "模型联网检索未完成" and not last.get("termination_reason"):
        cause = "该记录未保存服务商的具体终止原因"
    vendor = NATIVE_WEB_PROVIDERS.get(plan.get("web_provider"), "")
    result = (vendor + " " if vendor else "") + "公网检索未完成，本轮没有取得可引用的材料。"
    counts = [sum(s.get(key, 0) for s in steps if type(s.get(key)) is int) for key in ("searches", "opened", "finds")]
    if any(counts) and all(s.get("counts_known") is not False for s in steps):
        result += "已记录搜索 %d 次、开页 %d 次、页内查找 %d 次。" % tuple(counts)
    return result + (cause + "。" if cause else "")


def _collect_source(source, plan, terms, allowed, settings, *, active=None, progress=None):
    label = LABELS[source]
    deep_web = source == "web" and plan.get("web_depth") == "deep"
    steps = []
    needs_term = source in {"code", "documents"} or (
        source == "telegram" and not (plan["start_date"] or plan["end_date"]))
    if (source == "web" and not plan["web_queries"]) or (needs_term and not terms):
        return [], {"source": source, "label": label, "status": "skipped", "count": 0, "note": "缺少适用的检索词"}
    if source == "web":
        if deep_web and (not settings.web_configured or (settings.web_provider not in NATIVE_WEB_PROVIDERS and
                         not (settings.web_provider == "exa" and plan.get("search_objectives")))):
            return [], {"source": source, "label": label, "status": "unavailable", "count": 0,
                        "note": "模型自带公网搜索未启用，本轮深度检索未执行"}
        if not settings.web_configured:
            note = "公网检索已关闭"
            if settings.web_enabled:
                provider = NATIVE_WEB_PROVIDERS.get(settings.web_provider)
                note = f"请检查 {provider} 自带搜索的模型、服务地址及密钥" if provider else "未配置 Exa API Key"
            return [], {"source": source, "label": LABELS[source], "status": "unavailable", "count": 0,
                        "note": note}
        rows, capped, steps = _web(settings, plan, active=active, progress=progress) if active is not None or progress is not None else _web(settings, plan)
    else:
        with db.get_db_connection() as connection:
            _read_snapshot(connection)
            if source == "events":
                rows, capped = _events(connection, plan, terms, allowed)
            elif source == "telegram":
                rows, capped = _telegram(connection, plan, terms)
            else:
                rows, capped = _other_local(connection, source, plan, terms)
    rows = list({row["record_id"]: row for row in rows}.values())
    start, end = bounds(plan)
    investigation = bool(plan.get("search_objectives")) and plan.get("web_depth") == "deep"
    if deep_web and investigation and plan["time_basis"] == "collected":
        start, end = None, None
    clock = "collected_at" if plan["time_basis"] == "collected" and source != "web" else "published_at"
    matching, unknown = [], []
    for row in rows:
        timestamp = normalize_event_time(row[clock])
        if (start or end) and not timestamp:
            row["date_status"] = "unknown"
            unknown.append(row)
        elif not ((start and timestamp < start) or (end and timestamp >= end)):
            matching.append(row)
    if not (investigation and deep_web):
        matching.sort(key=lambda item: normalize_event_time(item[clock]), reverse=True)
    limit = (32 if investigation else DEEP_WEB_LIMIT) if deep_web else PER_SOURCE
    selected = (matching + unknown)[:limit]
    capped |= len(matching) + len(unknown) > len(selected)
    prohibited = any(s.get("stop_reason") in ("content_filter", "refused", "authentication_error", "cancelled") for s in steps)
    if investigation and deep_web and not prohibited and (selected or plan.get("_unread_publications")):
        selected, reading = _read_investigation_documents(selected, plan, settings, active)
        if reading:
            steps.append(reading)
    if investigation:
        from darkweb_collector import ai_deep_search, ai_investigation
        for row in selected:
            if row.get("passages"):
                supported = ai_deep_search.objectives_for_passages(plan, row)
                if supported:
                    row["evidence_role"] = "material"
                    row["objective_ids"] = list(dict.fromkeys([*row.get("objective_ids", []), *supported]))
            row["evidence_role"] = ai_investigation.role(row,plan)
            if row["source"] != "web":
                row["objective_ids"] = ai_investigation.local_objectives(row, plan)
        selected = [row for row in selected if row["evidence_role"] != "blocked"]
    notes = []
    if capped:
        notes.append("展示限量候选，或部分检索请求未完成")
    if unknown:
        notes.append("时间未知的候选仅作补充，不计入时窗内披露")
    if source == "web" and plan["time_basis"] == "collected":
        notes.append("采集时窗用于平台记录，公网补查前后公开披露" if investigation else "公网以网页发布日期检索")
    partial = capped or (source == "web" and settings.web_provider in NATIVE_WEB_PROVIDERS and bool(unknown))
    status = "partial" if partial else "ok" if selected else "empty"
    coverage = {"source": source, "label": label, "count": len(selected)}
    if deep_web or steps:
        domains = len({urlsplit(row["url"]).hostname.rstrip(".").removeprefix("www.") for row in selected})
        coverage.update(research_steps=steps, distinct_domains=domains)
        if deep_web and domains == 1:
            notes.append("候选只覆盖一个域名，缺少跨站佐证")
            status = "partial"
        incomplete = [s for s in steps if s["status"] in {"error", "partial"}]
        if incomplete:
            notes.extend(s["note"] for s in incomplete if s.get("note"))
            status = "error" if all(s["status"] == "error" for s in steps) else "partial"
    return selected, mark_web_review({**coverage, "status": status, "note": "。".join(notes)})


def collect(plan, allowed, settings, *, active=None, progress=None):
    from darkweb_collector.ai_providers import ProviderError
    sources = [s for s in LABELS if s in plan["sources"] and
               (s in allowed or (s == "events" and set(plan["event_types"]).intersection(allowed)))]
    terms = _query_terms([plan["subject"], *plan["terms"]])
    alias_note = ""
    if set(sources).difference({"web"}) and terms:
        try:
            terms = expand_local_aliases(plan, allowed)
        except Exception:
            alias_note = "企业别名加载失败，已用本轮关键词查询。"
    result, coverage = [], []
    # Keep within the existing DB pool; the external search never holds a database connection.
    with ThreadPoolExecutor(max_workers=3, thread_name_prefix="ai-source") as pool:
        futures = {s: pool.submit(_collect_source, s, plan, terms, allowed, settings,
                                  **({"active":active,"progress":progress} if s == "web" and (active or progress) else {})) for s in sources}
        for source, future in futures.items():
            try:
                rows, status = future.result()
                result.extend(rows)
                if alias_note and source != "web" and status["status"] in {"ok", "empty", "partial"}:
                    status.update(status="partial", note=alias_note + status["note"])
            except Exception as exc:
                note = str(exc) if isinstance(exc, ProviderError) else "此来源查询失败或未初始化"
                status = {"source": source, "label": LABELS[source], "status": "error", "count": 0, "note": note}
            coverage.append(status)
    return number_evidence(result), coverage


def number_evidence(rows):
    urls, excerpts = {}, {}
    for i, row in enumerate(rows, 1):
        row["id"] = f"E{i}"
        row.pop("same_origin_as", None)
        if row["url"]:
            urls.setdefault(row["url"].rstrip("/"), row["id"])
    for row in rows:
        refs = [row["url"], *_URL.findall(row["excerpt"])]
        for ref in refs:
            original = urls.get(safe_url(ref.rstrip(".,;:!?")).rstrip("/"))
            if original and original != row["id"]:
                row["same_origin_as"] = original
                break
        if len(row["excerpt"]) >= 40:
            original = excerpts.setdefault(row["excerpt"], row["id"])
            if original != row["id"]:
                row.setdefault("same_origin_as", original)
    return rows
