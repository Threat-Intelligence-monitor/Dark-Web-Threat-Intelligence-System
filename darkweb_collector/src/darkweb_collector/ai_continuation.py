"""Keep an attributable, bounded evidence record when the user asks to investigate the same subject further."""
from __future__ import annotations

from hashlib import sha256
import json
import re
from unicodedata import normalize
from urllib.parse import urlsplit

from darkweb_collector import ai_evidence, ai_providers


_REF = re.compile(r"(?<![a-z0-9])E[1-9]\d*(?!\d)", re.I)
_ID = re.compile(r"E[1-9]\d{0,5}")
_MORE = re.compile(r"(?:内容|资料|材料|信息|情报|线索)(?:量)?(?:还|仍|有点)?(?:不够(?:多|充分|详细|全面|丰富)|太少|偏少|太浅|太单薄)"
                   r"|(?:继续|再|进一步|接着|接下来)(?:帮我|给我|去|往下|深入|详细|多|实际)?(?:深挖|挖掘|调查|查找|查\b|查一下|查查|查更多|搜|检索|补查|追查|核查)"
                   r"|(?:深挖|多查|多找|多搜|查更多|搜更多|找更多)|(?:补充|补查|再找)(?:一下|一些|一点|更多)?(?:新的?|更多)?(?:公开)?(?:材料|资料|来源|线索|情报|细节)"
                   r"|\b(?:dig deeper|investigate further|find more|search (?:again|further)|not enough (?:detail|information))\b", re.I)
_NEW_TOPIC = re.compile(r"换(?:个|一个|成)?(?:话题|对象|主题|主体)|改查|另(?:外|行)查|从头(?:开始|再查|调查)|忽略(?:上轮|之前)|"
                        r"重新(?:开始|调查)|另起(?:一轮|一次|一项)|新(?:的|开|建)?(?:一轮|一次|一项)?(?:独立)?调查|不(?:要)?沿用(?:旧|之前|上)")
_NO_SEARCH = re.compile(r"(?:不要|不用|不需要|无需|无须|不必)(?:重新|再|继续)?(?:搜索|查询|调查|检索|再查|找)|只(?:用|根据|基于)(?:之前|刚才|上轮|上一轮)")
_TIME = re.compile(r"(?:最近|过去|近)\s*\d+\s*(?:天|日|周|个月|年)|(?:19|20)\d{2}(?:[年./-]\d{1,2}(?:[月./-]\d{1,2}日?)?)?")
_GENERIC = re.compile(r"请|帮我|帮忙|麻烦你?|针对|关于|有关|原有|此前|之前|(?:上|前|这|本)一?(?:轮|次)|前次|这个|这条|该(?:事件|组织|主体)|"
                      r"继续|深入|进一步|再|只(?:在|查|看)?|仅(?:在|查|看)?|从|到|至|看|找|补充|查|一点|一些|一下|更多|可以|能不能|能否|有些|还是|内容|量|材料|来源|资料|"
                      r"信息|情报|事实|细节|报道|原文|公告|一手|独立|公开|公网|平台库|数据库|库内|线索|可核对|可核验|尽量|"
                      r"详细|具体|相关|同题|这件事|上次|上一条|多|的|吗|呢|吧|\b(?:please|you|this|that|on|it|more|public|"
                      r"material|sources|evidence|details|again|the|and|for|can|could)\b", re.I)
_DASHES = str.maketrans("‐‑‒–—―−", "-------")
_CAP = ai_evidence.PER_SOURCE * (len(ai_evidence.LABELS) - 1) + ai_evidence.DEEP_WEB_LIMIT
_ORIGINAL_KINDS = {"text", "highlight", "source_text"}
_EXCERPT_LIMIT = 1600
_ADDENDUM = "【增补来源摘录】"
_MIXED = "既有材料与增补来源摘录已分项标注"
# Reserve room in the 512 KiB model request for instructions, the dated observations and JSON framing.
_MATERIAL_LIMIT = 256 * 1024


def is_request(question):
    return bool(isinstance(question, str) and not _REF.search(question) and not starts_new(question)
                and not _NO_SEARCH.search(question) and _MORE.search(question))


def starts_new(question):
    return bool(isinstance(question, str) and _NEW_TOPIC.search(question))


def cited_ids(answer):
    return set(re.findall(r"\[(E[1-9]\d{0,5})\]", answer or ""))


def inherited(row):
    return row.get("continuation_state") in {"retained", "updated"} and bool(row.get("origin_run_id"))


def _substantive(row):
    if row.get("evidence_role") == "blocked":
        return False
    if row.get("source") != "telegram":
        return True
    excerpt = row.get("excerpt")
    if not isinstance(excerpt, str):
        return False
    excerpt = excerpt.strip(" \r\n.。…")
    if excerpt == row.get("title"):
        excerpt = excerpt.rsplit(" · ", 1)[-1]
    return bool(excerpt and not re.fullmatch(r"(?:\[|【)?(?:图片或附件(?:消息)?|附件消息|仅附件|图片|视频)(?:\]|】)?", excerpt))


def baseline_rows(previous):
    """Raw stored candidates are not prior evidence until cited, or legitimately carried from an earlier citation."""
    if not previous or previous.get("status") != "succeeded" or not previous.get("id"):
        return []
    cited = cited_ids(previous.get("answer"))
    carried = bool(previous.get("plan", {}).get("continuation"))
    return [row for row in previous.get("evidence", ()) if _ID.fullmatch(str(row.get("id", ""))) and _substantive(row) and _keys(row)
            and (row["id"] in cited or (carried and inherited(row)))][:_CAP]


def _within_scope(row, plan, allowed):
    source = row.get("source")
    if source not in (plan.get("sources") or ()):
        return False
    if source == "events":
        from darkweb_collector.ai_store import EVENT_MODULES
        if row.get("event_type") not in allowed or row["event_type"] not in (plan.get("event_types") or EVENT_MODULES):
            return False
    elif source not in ai_evidence.LABELS or source not in allowed:
        return False
    if not (plan.get("start_date") or plan.get("end_date")):
        return True
    if source == "web" and plan.get("time_basis") == "collected" and plan.get("web_depth") == "deep" and plan.get("search_objectives"):
        # The collected-day window bounds local monitoring. Public disclosures can predate the monitored claim.
        return True
    field = "collected_at" if source != "web" and plan.get("time_basis") == "collected" else "published_at"
    timestamp = ai_evidence.normalize_event_time(row.get(field))
    try:
        start, end = ai_evidence.bounds(plan)
    except (ValueError, OverflowError):
        return False
    # Undated material remains supplementary, as in the original collection. Never carry a known out-of-window date.
    return not timestamp or not ((start and timestamp < start) or (end and timestamp >= end))


def _name(value):
    return " ".join(normalize("NFKC", value).casefold().split()) if isinstance(value, str) else ""


def subject_key(value):
    return re.sub(r"(?<=[a-z0-9])[\s-]+(?=[a-z0-9])", "-", _name(value).translate(_DASHES))


def mention(question, subject):
    name = subject_key(subject)
    if len(name) < 2 or name.startswith("未具名"):
        return None
    pieces = re.split(r"(?<=[a-z0-9])-(?=[a-z0-9])", name)
    start = r"(?<![a-z0-9_])(?<![a-z0-9_]-)" if name[0].isascii() and name[0].isalnum() else ""
    end = r"(?![a-z0-9_]|-[a-z0-9_])" if name[-1].isascii() and name[-1].isalnum() else ""
    return re.search(start + r"[\s-]+".join(re.escape(part) for part in pieces) + end, _name(question).translate(_DASHES))


def multiple_targets(match):
    join = r"(?:和|与|以及|及|、|&|\band\b|\bvs\.?)"
    other = (r"(?:(?!(?:its|their|the|defense|impact|tactics|incidents|mitigation|sources)\b)[a-z][a-z0-9_-]+"
             r"|[\u3400-\u9fff]{2,18}(?:公司|集团|银行|大学|空军|研究所)|另(?:一家|一个|一支)(?:机构|企业|组织|团体))")
    return any(re.search(other + r"\s*" + join + r"\s*$", match.string[:part.start()])
               or re.match(r"\s*" + join + r"\s*" + other, match.string[part.end():])
               for part in match.re.finditer(match.string))


def implicit(question):
    # An unrecognized named object must not silently inherit the adjacent chat topic.
    remainder = _GENERIC.sub("", _TIME.sub("", _MORE.sub("", _name(question))))
    return not any(c.isalnum() for c in remainder)


def compatible(previous, plan, allowed):
    from darkweb_collector.ai_store import EVENT_MODULES

    rows = baseline_rows(previous)
    if not rows:
        return False
    old = previous["plan"]
    subject = subject_key(old.get("subject"))
    previous_type, current_type = old.get("investigation_type"), plan.get("investigation_type")
    if (not subject or subject != subject_key(plan.get("subject")) or subject.startswith("未具名")
            or "unidentified" in (old.get("subject_status"), plan.get("subject_status"))
            or (previous_type and current_type and previous_type != current_type)
            or (old.get("time_basis") or "published") != (plan.get("time_basis") or "published")
            or not set(old.get("event_types") or EVENT_MODULES).issubset(plan.get("event_types") or EVENT_MODULES)):
        return False
    for field in ("start_date", "end_date"):
        current, prior = plan.get(field), old.get(field)
        if current and (not prior or (current > prior if field == "start_date" else current < prior)):
            return False
    return all(_within_scope(row, old, allowed) and _within_scope(row, plan, allowed) for row in rows)


def _keys(row):
    """Local identifiers belong to their permission scope. Never turn a private record into public evidence."""
    source = row.get("source")
    prefix = (source, row.get("event_type") if source == "events" else "")
    keys = []
    if source != "web" and row.get("record_id"):
        keys.append((*prefix, "id", str(row["record_id"])))
    link = ai_providers._public_link(row.get("url"), clean_tracking=True)
    if link:
        parts = urlsplit(link)
        keys.append((*prefix, "url", parts._replace(path=parts.path.rstrip("/") or "/").geturl()))
    return keys


def _source_passages(row):
    document = [p["text"] for p in (row.get("passages") or [])[:6] if isinstance(p, dict) and isinstance(p.get("text"), str)]
    if document:
        return document
    if row.get("verification") == _MIXED:
        return (row.get("excerpt") or "").split(_ADDENDUM)[1:]
    kind, verify = row.get("excerpt_kind"), row.get("verification") or ""
    if row.get("source") == "web":
        direct = (kind in _ORIGINAL_KINDS if kind else any(label in verify for label in
                  ("来源正文摘录", "网页正文摘录", "网页摘录", "搜索结果摘录")))
        if not direct:
            return []
    elif "仅搜索摘要" in verify:
        return []
    return [row["excerpt"]] if row.get("excerpt") else []


def _upgrade(old, fresh, run_id):
    normalized = _name(" ".join(_source_passages(old)))
    document = {_name(p["text"]): p for p in (fresh.get("passages") or [])[:6]
                if isinstance(p, dict) and isinstance(p.get("text"), str)}
    previous_doc = {_name(p["text"]): p for p in (old.get("passages") or [])[:6]
                    if isinstance(p, dict) and isinstance(p.get("text"), str)}
    seen = list(old.get("_passage_hashes") or ())[-12:]
    novel = []
    for raw in _source_passages(fresh):
        passage = ai_evidence.text(raw, 800)
        key = _name(passage).strip(" ,，。.!！?？")
        if not key or not any(c.isalnum() for c in key):
            continue
        digest = sha256(key.encode()).hexdigest()[:24]
        text_key = _name(raw)
        if digest not in seen and (key not in normalized or (text_key in document and text_key not in previous_doc)):
            novel.append(passage)
            seen.append(digest)
            normalized += " " + key
            if text_key in document:
                previous_doc[text_key] = document[text_key]
    if not novel:
        return False
    prior_text = old.get("excerpt") or ""
    if prior_text and not old.get("_passage_hashes"):
        prior_text = f"【{old.get('verification') or '既有材料'}】" + prior_text
    # Preserve earlier evidence and leave room for a new source passage even when the old excerpt is long.
    addition = " ".join(novel)[:800]
    space = _EXCERPT_LIMIT - len(addition) - len(_ADDENDUM) - 1
    if len(prior_text) > space:
        prior_text = prior_text[:space - 1].rstrip() + "…"
    old.update(excerpt=(prior_text + "\n" + _ADDENDUM + addition).strip(), verification=_MIXED,
               excerpt_kind="mixed", _passage_hashes=seen[-12:])
    if previous_doc:
        passages = list(previous_doc.values())
        old["passages"] = passages if len(passages) <= 6 else passages[:3] + passages[-3:]
    if not old.get("read_url") and (read_url := ai_providers._public_link(fresh.get("read_url"), clean_tracking=True)):
        old["read_url"] = read_url
    if run_id and old.get("continuation_state") != "added":
        old["updated_run_id"] = run_id
    return True


def _weight(row):
    fields = ("title", "excerpt", "passages", "verification", "source_label", "origin_note", "objective_ids")
    return 192 + len(json.dumps([row.get(k) for k in fields], ensure_ascii=False, separators=(",", ":")).encode())


def combine(previous, fresh_rows, plan, allowed, *, run_id=None):
    """Return evidence with stable IDs and distinct counts. An incompatible request starts a separate search."""
    fresh = [row for row in fresh_rows if _within_scope(row, plan, allowed)]
    if not compatible(previous, plan, allowed):
        return fresh, {}
    rows = []
    by_key, origins, fresh_ids = {}, {}, {}
    for item in baseline_rows(previous):
        row = dict(item, continuation_state="retained", origin_run_id=item.get("origin_run_id") or previous["id"])
        row.pop("cited_this_run", None)
        rows.append(row)
        for key in _keys(row):
            by_key.setdefault(key, row)
    old_ids = {row["id"] for row in rows}
    next_id = max(int(key[1:]) for key in old_ids) + 1
    repeated = set()
    size = sum(_weight(row) for row in rows)
    capped = size > _MATERIAL_LIMIT
    for item in fresh:
        if not _substantive(item) or not (keys := _keys(item)):
            continue
        match = next((by_key[k] for k in keys if k in by_key), None)
        if match is None:
            weight = _weight(item)
            if len(rows) >= _CAP or size + weight > _MATERIAL_LIMIT:
                capped = True
                continue
            match = dict(item, id=f"E{next_id}", continuation_state="added", origin_run_id=run_id or "")
            match.pop("same_origin_as", None)
            rows.append(match)
            next_id += 1
            size += weight
        else:
            if match["id"] in old_ids:
                repeated.add(match["id"])
            if match.get("source") == "web":
                dates = [ai_providers._source_date(r.get("published_at")) for r in (match, item)]
                if all(dates) and dates[0] != dates[1]:
                    match["published_at"] = ai_providers._agreed_date(dates)
                    if not match["published_at"]:
                        match["date_status"] = "unknown"
            revised = dict(match)
            if _upgrade(revised, item, run_id):
                delta = _weight(revised) - _weight(match)
                if delta <= 0 or size + delta <= _MATERIAL_LIMIT:
                    match.update(revised)
                    size += delta
                    if match["id"] in old_ids:
                        match["continuation_state"] = "updated"
                else:
                    capped = True
        if item.get("objective_ids"):
            match["objective_ids"] = list(dict.fromkeys([*match.get("objective_ids", ()), *item["objective_ids"]]))[:8]
        for key in keys:
            by_key.setdefault(key, match)
        if item.get("id"):
            fresh_ids[item["id"]] = match["id"]
        if item.get("same_origin_as"):
            origins[match["id"]] = item["same_origin_as"]
    # Fresh E numbers are local to collect(). Map their relations before they can collide with historical IDs.
    # Also recover references from a new repost to a previously retained original using the normal source matcher.
    visible = {row["id"] for row in rows}
    number_map = {f"E{i}": row["id"] for i, row in enumerate(rows, 1)}
    relations = ai_evidence.number_evidence([dict(row) for row in rows])
    for row, derived in zip(rows, relations):
        old_relation = row.get("same_origin_as")
        relation = old_relation if old_relation in old_ids else fresh_ids.get(origins.get(row["id"]))
        if not relation or relation == row["id"]:
            relation = number_map.get(derived.get("same_origin_as"))
        row.pop("same_origin_as", None)
        row.pop("origin_url", None)
        if relation in visible and relation != row["id"]:
            row["same_origin_as"] = relation
    counts = {state: sum(row["continuation_state"] == state for row in rows) for state in ("retained", "added", "updated")}
    counts.update(baseline_run_id=previous["id"], repeated=len(repeated) - counts["updated"], capped=capped)
    return rows, counts
