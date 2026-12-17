"""Query stored public channel messages alongside native intelligence, before pagination."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from darkweb_collector import telegram_monitoring
from darkweb_collector.db import _event_search_filters, _normalized_intelligence_filters
from darkweb_collector.normalized_intelligence import normalized_event_to_detail, normalized_event_to_list_item
from darkweb_collector.search_index import indexed_search_filter, prefer_keyword_index
from darkweb_collector.search_schema import DISCLOSURE_TIME, SEVERITY_RANK, event_order, missing_time_sql, normalize_event_time


_TELEGRAM_CATEGORY_LABELS = {
    "data_leak": "数据泄露线索",
    "attack": "攻击活动线索",
    "vulnerability": "漏洞线索",
    "other": "频道消息",
}


def _telegram_intelligence_event(row: dict) -> dict[str, Any]:
    text = row["text"].strip()
    ocr_text = row["ocr_text"].strip() if row["ocr_status"] == "done" else ""
    category = _TELEGRAM_CATEGORY_LABELS.get(row["event_type"], "频道消息")
    title = " ".join(next((line for line in text.splitlines() if line.strip()), "").split())
    if not title.strip(" .。…"):
        has_media = row.get("has_media") or row.get("media")
        title = f"{row['source_title'] or row['source_username']} · {'图片或附件' if has_media else category}"
    return {
        "event_id": f"telegram:{row['id']}",
        "source_kind": "telegram",
        "raw_source_type": "telegram_messages",
        "source_site_name": row["source_username"],
        "event_type": "telegram",
        "category": category,
        "leak_type": "",
        "title": title[:110],
        "attacker": "",
        "victim": "",
        "industry": "",
        "source": row["source_title"] or row["source_username"],
        "region": "",
        "disclosure_time": row["published_at"],
        "severity": "",
        "risk_score": None,
        "risk_reasons": [],
        "mirror_resources": [],
        "screenshot_resources": [],
        "detail_text": text,
        "metadata": {
            "raw_source_type_label": "Telegram",
            "updated_time": row["first_seen_at"],
            "source_label": row["source_title"] or row["source_username"],
            "summary": text if text.strip(" .。…") else ocr_text,
        },
        "source_url": row["url"],
        "first_seen_at": row["first_seen_at"],
        "source_edited_at": row["edited_at"],
        "source_record_id": row["id"],
        "source_username": row["source_username"],
        "sender": row["sender"],
        "value_level": row["value_level"],
        "review_status": row["review_status"],
        "ocr_text": ocr_text,
    }


def telegram_intelligence_item(row: dict, query: str) -> dict[str, Any]:
    event = _telegram_intelligence_event(row)
    item = normalized_event_to_list_item(event)
    searchable_body = " ".join(row[key] for key in ("text", "source_title", "source_username", "sender")).lower()
    terms = query.lower().split()
    image_terms = [term for term in terms if term not in searchable_body]
    from_image = bool(image_terms and event["ocr_text"])
    summary = event["metadata"]["summary"]
    if from_image:
        lines = event["ocr_text"].splitlines()
        summary = next((line.strip() for line in lines if any(term in line.lower() for term in image_terms)), event["ocr_text"])
    if len(summary) > 500:
        lower = summary.lower()
        first_hit = min((lower.index(term) for term in image_terms or terms if term in lower), default=0)
        start = max(0, first_hit - 110) if first_hit >= 450 else 0
        summary = ("…" if start else "") + summary[start:start + 499]
    return {
        **item,
        "sourceUrl": event["source_url"],
        "disclosureTimeUtc": normalize_event_time(row["published_at"]),
        "sourceRecordId": event["source_record_id"],
        "sourceUsername": event["source_username"],
        "sender": event["sender"],
        "firstSeenTimeRaw": event["first_seen_at"],
        "sourceEditedTimeRaw": event["source_edited_at"],
        "valueLevel": event["value_level"],
        "reviewStatus": event["review_status"],
        "searchMatch": "ocr" if from_image else "message",
        "summary": summary,
    }


def build_telegram_intelligence_detail(message_id: str) -> dict[str, Any] | None:
    message = telegram_monitoring.get_message(message_id)
    if not message or not message["in_scope"] or message["review_status"] == "false_positive":
        return None
    event = _telegram_intelligence_event({
        **message, "ocr_text": message["ocr"]["text"], "ocr_status": message["ocr"]["status"],
    })
    return {
        **normalized_event_to_detail(event),
        "source_record_id": message_id,
        "source_username": event["source_username"],
        "sender": event["sender"],
        "first_seen_at": event["first_seen_at"],
        "source_edited_at": event["source_edited_at"],
        "value_level": event["value_level"],
        "review_status": event["review_status"],
        "ocr": message["ocr"],
        "media": message.get("album_media") or message["media"],
    }


_PREVIEW_COLUMNS = """m.id,m.source_id,m.album_id,m.source_title,m.source_username,m.sender,m.text,m.ocr_text,m.ocr_status,
    m.media_types_mask>0 AS has_media,m.event_type,m.published_at,m.first_seen_at,m.edited_at,
    m.value_level,m.review_status,m.url"""


def _second_bound(value: str) -> str:
    # Telegram persists UTC timestamps at whole seconds. Rounding a bound up
    # preserves both an inclusive start and an exclusive end, including fractions.
    stamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if stamp.tzinfo is None:
        stamp = stamp.replace(tzinfo=timezone.utc)
    if stamp.microsecond:
        stamp = stamp.replace(microsecond=0) + timedelta(seconds=1)
    return stamp.astimezone(timezone.utc).isoformat(timespec="seconds")


def _post_predicate(query: str) -> tuple[list[str], list[str]]:
    clauses, parameters = telegram_monitoring.message_search_filter(query)
    return ["m.in_scope=1", "m.review_status<>'false_positive'", *clauses], parameters


def _ranked_posts(conditions: list[str]) -> str:
    # Match an album member before selecting its representative: caption-only
    # preference must not discard a sibling whose OCR supplied the match.
    return f"""SELECT id FROM (
        SELECT m.id, ROW_NUMBER() OVER (PARTITION BY {telegram_monitoring._POST_KEY}
                   ORDER BY CASE WHEN m.text='' THEN 1 ELSE 0 END,m.message_id) AS position
        FROM telegram_messages m WHERE {' AND '.join(conditions)}
    ) album_members WHERE position=1"""


def search_telegram_evidence(connection, *, query: str, since: str | None = None,
                             until: str | None = None, limit: int = 20,
                             time_basis: str = "published") -> list[dict]:
    """Read bounded, already-stored evidence using the caller's authorized DB snapshot."""
    if (not query.strip() and not (since or until)) or len(query) > 300 or not 1 <= limit <= 100:
        raise ValueError("Telegram 证据检索需要关键词或时间范围，条数上限为 1-100")
    clock = {"published": "m.published_at", "collected": "m.first_seen_at"}.get(time_basis)
    if clock is None:
        raise ValueError("Telegram 时间口径须为 published 或 collected")
    # A fresh database may not have any Telegram data. Never initialize tables
    # or issue a DDL statement from an assistant's read-only query.
    if getattr(connection, "backend_name", "") == "postgresql":
        exists = connection.execute("SELECT 1 FROM information_schema.tables WHERE "
                                    "table_schema=current_schema() AND table_name='telegram_messages'").fetchone()
    else:
        exists = connection.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='telegram_messages'").fetchone()
    if not exists:
        return []
    conditions, parameters = _post_predicate(query)
    if since or until:
        conditions.append(f"{clock}<>''")
    if since:
        conditions.append(f"{clock}>=?")
        parameters.append(_second_bound(since))
    if until:
        conditions.append(f"{clock}<?")
        parameters.append(_second_bound(until))
    rows = connection.execute(f"""WITH posts AS ({_ranked_posts(conditions)})
        SELECT {_PREVIEW_COLUMNS} FROM telegram_messages m JOIN posts p ON p.id=m.id
        ORDER BY {clock} DESC,m.message_id DESC,m.id DESC LIMIT ?""", (*parameters, limit)).fetchall()
    evidence = []
    for row in rows:
        item = telegram_intelligence_item(dict(row), query)
        ocr_only = (not row["text"].strip(" \n\t\r.。…") and row["ocr_status"] == "done" and bool(row["ocr_text"]))
        evidence.append({
            "id": row["id"], "title": item["title"], "excerpt": item["summary"],
            "dedup_key": f"{row['source_id']}:album:{row['album_id']}" if row["album_id"] else row["id"],
            "source_title": row["source_title"] or row["source_username"], "url": row["url"],
            "published_at": row["published_at"], "collected_at": row["first_seen_at"],
            "search_match": "ocr" if ocr_only else item["searchMatch"], "review_status": row["review_status"],
        })
    return evidence


def mixed_telegram_scope(connection, *, query, types, filters, since):
    """Return the Telegram predicate only when the query has eligible stored posts."""
    if types and "telegram" not in types:
        return None
    # Channel posts do not have normalized severity, risk, actor, industry
    # or geography. Likewise, matching a channel handle does not identify an actor.
    if (any(str(value or "").strip() for key, value in filters.items() if key != "min_risk_score")
            or filters.get("min_risk_score") is not None):
        return None
    conditions, parameters = _post_predicate(query)
    if since:
        conditions.append("m.first_seen_at>=?")
        parameters.append(_second_bound(since))
    exists = connection.execute("SELECT 1 FROM telegram_messages m WHERE " + " AND ".join(conditions) +
                                " LIMIT 1", parameters).fetchone()
    return (conditions, parameters) if exists else None


def search_mixed_events(connection, *, telegram_scope, query, event_type, types, since, filters,
                        recent_since, page, page_size, sort, indexed):
    """Rank narrow keys once across both stores, then hydrate only the selected page."""
    native_filters = _event_search_filters(connection, types=types, since=since, **filters)
    has_grams = False
    if indexed:
        where, arguments, has_grams = indexed_search_filter(connection, query, native_filters)
        table, severity = "intelligence_search_documents", "severity_rank"
    else:
        where, arguments = _normalized_intelligence_filters(query=query, extra=native_filters)
        table, severity = "normalized_intelligence_events", SEVERITY_RANK
    tg_conditions, tg_arguments = telegram_scope
    # Compare like precision across both stores. The source contract for
    # Telegram dates is YYYY-MM-DDTHH:MM:SS+00:00.
    def utc_key(column):
        return f"CASE WHEN LENGTH({column})=25 THEN SUBSTR({column},1,19) || '.000000' || SUBSTR({column},20) ELSE {column} END"

    order = event_order(DISCLOSURE_TIME, missing_time_sql(DISCLOSURE_TIME), "severity_rank")[sort]
    direction = "ASC" if sort == "oldest" else "DESC"
    order = order.replace(f"event_id {direction}", f"message_number {direction}, event_id {direction}")
    offset = (page - 1) * page_size
    page_end = offset + page_size
    # Reuse expensive keyword matches; keep the normal browse query indexable.
    # A global page needs at most its end position from each sorted source.
    materialization = "MATERIALIZED" if query else "NOT MATERIALIZED"
    statement = f"""WITH telegram_posts AS ({_ranked_posts(tg_conditions)}),
        native_matches AS {materialization} (
            SELECT event_id,event_type,report_time,{DISCLOSURE_TIME},{severity} AS severity_rank,
                   risk_score,0 AS message_number FROM {table}{where or ' WHERE 1=1'}
              AND event_type IN ('ransomware','data_leak','vulnerability')
        ), telegram_matches AS MATERIALIZED (
            SELECT 'telegram:' || m.id AS event_id,'telegram' AS event_type,
                   {utc_key("m.first_seen_at")} AS report_time,{utc_key("m.published_at")} AS {DISCLOSURE_TIME},
                   0 AS severity_rank,0 AS risk_score,m.message_id AS message_number
            FROM telegram_posts p JOIN telegram_messages m ON m.id=p.id
        ), totals AS (
            SELECT event_type,COUNT(*) AS total,COUNT(CASE WHEN report_time>=? THEN 1 END) AS recent
            FROM native_matches GROUP BY event_type
            UNION ALL
            SELECT 'telegram',COUNT(*),COUNT(CASE WHEN report_time>=? THEN 1 END) FROM telegram_matches
        ), bounds AS (
            SELECT CAST(COALESCE(SUM(total),0) AS BIGINT) AS n FROM totals WHERE ?='' OR event_type=?
        ), native_page AS (
            SELECT * FROM native_matches WHERE ?='' OR event_type=? ORDER BY {order} LIMIT ?
        ), telegram_page AS (
            SELECT * FROM telegram_matches WHERE ?='' OR event_type=? ORDER BY {order} LIMIT ?
        ), selected AS (
            SELECT * FROM (SELECT * FROM native_page UNION ALL SELECT * FROM telegram_page) page_keys
            ORDER BY {order} LIMIT ? OFFSET (
                SELECT CASE WHEN n=0 THEN 0 WHEN ?<n THEN ? ELSE ((n-1)/?)*? END FROM bounds)
        )
        SELECT event_type,'' AS event_id,total,recent,0 AS position FROM totals
        UNION ALL
        SELECT event_type,event_id,0,0,ROW_NUMBER() OVER (ORDER BY {order}) FROM selected
        ORDER BY position"""
    parameters = (*tg_arguments, *arguments, recent_since, recent_since, event_type, event_type,
                  event_type, event_type, page_end, event_type, event_type, page_end,
                  page_size, offset, offset, page_size, page_size)
    with prefer_keyword_index(connection, has_grams):
        rows = connection.execute(statement, parameters).fetchall()
    counts, recent_counts, selected = {}, {}, []
    for row in rows:
        if row["position"]:
            selected.append((row["event_type"], row["event_id"]))
        else:
            counts[row["event_type"]] = int(row["total"])
            recent_counts[row["event_type"]] = int(row["recent"])

    records = {}
    telegram_ids = [key.removeprefix("telegram:") for kind, key in selected if kind == "telegram"]
    native_ids = [key for kind, key in selected if kind != "telegram"]
    if telegram_ids:
        slots = ",".join("?" for _ in telegram_ids)
        for row in connection.execute(f"SELECT {_PREVIEW_COLUMNS} FROM telegram_messages m WHERE m.id IN ({slots})",
                                      telegram_ids).fetchall():
            records["telegram:" + row["id"]] = dict(row)
    if native_ids:
        slots = ",".join("?" for _ in native_ids)
        for row in connection.execute(f"SELECT * FROM normalized_intelligence_events WHERE event_id IN ({slots})",
                                      native_ids).fetchall():
            records[row["event_id"]] = dict(row)
    total = counts.get(event_type, 0) if event_type else sum(counts.values())
    return {"rows": [records[key] for _, key in selected], "counts": counts, "recent_counts": recent_counts,
            "page": min(page, max(1, (total + page_size - 1) // page_size))}
