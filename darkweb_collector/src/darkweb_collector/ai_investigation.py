"""Intelligence requirements, source roles and dated observations from original documents."""

from __future__ import annotations

from datetime import date
from calendar import month_abbr, month_name
import re


PLANNING = """深度检索先确定需要回答的情报问题。web_queries 给出可分别执行的公开查询，按需要拟定不同来源、当地语言、年份或实体别名。
给出 search_objectives，每项含 id 和 query_indices，用从 1 开始的序号引用 web_queries 中的查询。组织画像用 identity、activity、behavior、response。
泄露线索用 disclosure、identity、impact、response；其他事件用 disclosure、timeline、impact、response。
区分线索发布者、材料提及的企业、正式回应与实际影响。未具名机构保留未具名，仅凭上轮企业名、行业、规模不能确认归属。
“监测发现”的日期是采集日期，分别查证事件日期和披露日期。只使用可公开发送的文字，不将库内记录、联系方式、账号或样本内容放进搜索词。"""

WRITING = """按调查问题选择事实。材料带 passages 时优先核对其原句，PDF 的 page 是物理页码。按时间区分已发生的事件、组织发帖声称的活动、机构评估和后续回应。
同一原文记载不同月份或不同事件，应分别提取，并保留是谁说的。在不同栏目中只展开一次相同的影响数字。只把日期或数字归给真正给出它的来源。
部分来源只有搜索摘要。企业主体介绍与隐私政策只能用于身份背景。未点名的机构保留未具名状态。只有原始披露或当事方回应把同一事件明确对应到实名主体时，才能给出该归属并引用原文。
若快照含新的事实优先写出新增内容，既有仍相关的证据可继续引用。检索统计和问题覆盖由来源面板展示。"""

_EXPOSURE = re.compile(r"泄[露漏]|外泄|售卖帖|泄密|\b(?:data breach|data leak|exposure)\b", re.I)
_ANONYMOUS = re.compile(
    r"(?:未具名(?:的)?|未点名(?:的)?|某(?:一?家)?)(?:[\u3400-\u9fff]{0,11}?)(资管机构|基金公司|金融机构|投资机构|银行|公司|企业|机构)"
)
_BLOCKED = re.compile(
    r"waf\s*拦截|请求被拦截|安全验证中|access denied|just a moment\s*[.!…]*$|verify (?:you are|that you are) human|captcha challenge",
    re.I,
)
_BACKGROUND = re.compile(
    r"隐私(?:权)?政策|隐私声明|个人信息保护政策|privacy (?:policy|notice)|名称混同|公司简介|联系我们|about us|contact us",
    re.I,
)
_THEMES = {
    "identity": (
        "身份与关联",
        r"身份|别名|主体|组织背景|成员|affiliat|alias|identity|profile",
        ("主体身份 关联关系 官方资料", "identity affiliations public profile"),
    ),
    "activity": (
        "公开活动与时间",
        r"活动|案例|时间线|campaign|timeline|activity",
        ("代表活动 历年公开通报", "documented campaigns dated activity reports"),
    ),
    "behavior": (
        "行为特点与影响",
        r"手法|行为|technique|tactic|behavio",
        ("公开通报 行为特点 影响", "observed behavior defensive analysis"),
    ),
    "disclosure": (
        "最早公开披露",
        r"首发|披露|原帖|通报|disclos|initial|first report",
        ("首次公开披露 事件通报", "initial public disclosure incident report"),
    ),
    "timeline": (
        "事件经过与时间",
        r"时间|经过|timeline|chronolog",
        ("事件经过 发布时间", "event chronology publication dates"),
    ),
    "impact": (
        "实际影响与对象",
        r"影响|范围|对象|impact|affected|disrupt",
        ("影响范围 业务影响 公开报告", "affected services documented impact"),
    ),
    "response": (
        "回应与独立佐证",
        r"回应|澄清|否认|监管|防护|response|statement|mitigat|advisory",
        ("当事方回应 主管机构公告 后续进展", "official response independent assessment follow-up"),
    ),
}
_TOPICS = {
    "actor": ("identity", "activity", "behavior", "response"),
    "exposure": ("disclosure", "identity", "impact", "response"),
    "incident": ("disclosure", "timeline", "impact", "response"),
}


def approved_queries(values, keys=()):
    from darkweb_collector.ai_deep_search import public_query

    allowed = []
    for raw in values if isinstance(values, list) else []:
        q = public_query(raw, keys)
        if q and q not in allowed:
            allowed.append(q)
    return allowed[:32]


def prepare(plan, question, raw, previous_plan):
    """Only classified public search terms may enter a provider request."""
    # Pasted Chinese briefs often have line breaks inside the entity description.
    question = re.sub(r"(?<=[\u3400-\u9fff])\s+(?=[\u3400-\u9fff])", "", question)
    exposure = bool(
        _EXPOSURE.search(question)
        or previous_plan.get("investigation_type") == "exposure"
        and plan["subject"].casefold() == (previous_plan.get("subject") or "").casefold()
    )
    if exposure and _ANONYMOUS.search(question) and plan["subject"] not in question:
        plan.pop("answer_kind", None)
        plan.pop("profile_sections", None)
    kind = "actor" if plan.get("answer_kind") == "actor_profile" else "exposure" if exposure else "incident"
    pool = list(plan["web_queries"])
    anonymous = _ANONYMOUS.search(question) if kind == "exposure" else None
    if anonymous:
        category = anonymous[1]
        plan.update(subject="未具名" + category, subject_status="unidentified")
        plan["terms"] = [category, *[t for t in plan["terms"] if t in question and t != category]]
        # A guessed company can survive in a weak planner's translations. Build the anonymous
        # branch only from its public category, plus a candidate literally named in this question.
        candidate = raw.get("subject")
        named = (
            isinstance(candidate, str)
            and candidate in question
            and candidate not in (category, plan["subject"])
            and not _ANONYMOUS.search(candidate)
        )
        pool = ([category + " 网络安全事件公开报道"] + ([candidate + " 公开回应"] if named else [])) if pool else []
        if named:
            plan["candidate_subject"] = candidate
        if (
            (plan.get("start_date") or plan.get("end_date"))
            and re.search(r"监测发现|监测到|采集到", question)
            and not re.search(r"按(?:发帖|发布|披露)(?:日|时间)|(?:发布|披露)于", question)
        ):
            plan["time_basis"] = "collected"
    plan["investigation_type"] = kind
    ids = _TOPICS[kind]
    buckets = {key: [] for key in ids}
    declared = raw.get("search_objectives")
    for obj in declared if isinstance(declared, list) and not anonymous else []:
        if isinstance(obj, dict) and isinstance(obj.get("id"), str) and obj["id"] in buckets:
            buckets[obj["id"]].extend(q for q in approved_queries(obj.get("queries")) if q in pool)
            original = raw.get("web_queries")
            indices = obj.get("query_indices")
            if isinstance(original, list) and isinstance(indices, list):
                indexed = [original[i - 1] for i in indices[:32] if type(i) is int and 1 <= i <= len(original)]
                buckets[obj["id"]].extend(q for q in approved_queries(indexed) if q in pool)
    used = {q for items in buckets.values() for q in items}
    for q in pool:
        if q not in used:
            task = next((k for k in ids if re.search(_THEMES[k][1], q, re.I)), ids[0])
            buckets[task].append(q)
    names = [anonymous[1]] if anonymous else [plan["subject"], *plan["terms"]]
    seeds = list(
        dict.fromkeys(
            s
            for s in names
            if re.fullmatch(r"[\w][\w .·-]{1,69}", s) and any(s.casefold() in q.casefold() for q in pool)
        )
    )
    for key, queries in buckets.items():
        if seeds:
            for i, suffix in enumerate(_THEMES[key][2]):
                queries.append(seeds[min(i, len(seeds) - 1)] + " " + suffix)
        buckets[key] = approved_queries(queries)[:8]
    plan["search_objectives"] = [{"id": k, "label": _THEMES[k][0], "queries": buckets[k]} for k in ids]
    plan["web_queries"] = list(dict.fromkeys(q for k in ids for q in buckets[k]))


def role(row, plan):
    title = str(row.get("title") or "")
    if _BLOCKED.search(title):
        return "blocked"
    if row.get("source") == "telegram" and not row.get("excerpt") and title.endswith("图片或附件"):
        return "lead"
    if plan.get("investigation_type") == "exposure":
        if _BACKGROUND.search(title) or re.search(
            r"/(?:privacy(?:-policy)?|about-us)(?:[./?#]|$)", str(row.get("url") or ""), re.I
        ):
            return "background"
        if row.get("source") == "web" and title.casefold() in {
            str(v).casefold() for v in (plan.get("subject"), *plan.get("terms", []))
        }:
            if not row.get("passages") and _BACKGROUND.search(str(row.get("excerpt") or "")):
                return "background"
    return row.get("evidence_role") or "material"


def local_objectives(row, plan):
    value = row.get("title", "") + " " + row.get("excerpt", "")
    return [
        obj["id"]
        for obj in plan.get("search_objectives", [])
        if obj["id"] in _THEMES and re.search(_THEMES[obj["id"]][1], value, re.I)
    ]


def link_overlapping_text(rows):
    """Tag highly overlapping attributed text; retain both records and their separate publishers."""
    fingerprints = []
    for row in rows:
        row.pop("text_overlap_with", None)
        parts = [p["text"] for p in row.get("passages", []) if p.get("text")]
        if not parts and (row.get("source") != "web" or row.get("excerpt_kind") in ("text", "highlight")):
            parts = [row.get("excerpt") or ""]
        body = re.sub(r"[\W_]+", "", " ".join(parts).casefold())[:2400]
        if len(body) < 100 or row.get("evidence_role") in ("blocked", "background", "lead"):
            continue
        grams = {body[i : i + 5] for i in range(len(body) - 4)}
        if len(grams) < 30:
            continue
        for original, other in fingerprints:
            if len(grams & other) >= 0.86 * len(grams | other):
                row["text_overlap_with"] = original
                break
        else:
            fingerprints.append((row["id"], grams))


_MONTHS = {s.casefold(): i for i in range(1, 13) for s in (month_name[i], month_abbr[i])}
_EN_MONTH = "|".join(sorted(_MONTHS, key=len, reverse=True))
_DATE = re.compile(
    rf"(?<!\d)(20\d{{2}}|19\d{{2}})[年/-](\d{{1,2}})月?(?:[/.-](\d{{1,2}})\b|(\d{{1,2}})日)?"
    rf"|\b({_EN_MONTH})\.?\s+(?:(\d{{1,2}}),?\s+)?((?:19|20)\d{{2}})\b"
    rf"|\b(\d{{1,2}})\s+({_EN_MONTH})\.?\s+((?:19|20)\d{{2}})\b",
    re.I,
)
_CLAIM = re.compile(r"声称|宣称|自称|据称|\bclaim(?:s|ed|ing)?\b|purport(?:ing|ed)?|alleg(?:e|ed|ation)", re.I)
_RESPONSE = re.compile(r"回应|公告|宣布|通报|否认|澄清|\b(?:announced|issued|denied|responded)\b", re.I)
_DENIAL = re.compile(r"否认|辟谣|澄清|\b(?:denied|refuted|disputed|clarified)\b", re.I)


def _date_value(match):
    if match[1]:
        year, month, day = int(match[1]), int(match[2]), match[3] or match[4]
    elif match[5]:
        year, month, day = int(match[7]), _MONTHS[match[5].casefold()], match[6]
    else:
        year, month, day = int(match[10]), _MONTHS[match[9].casefold()], match[8]
    try:
        value = date(year, month, int(day or 1))
    except ValueError:
        return ""
    return value.isoformat() if day else value.isoformat()[:7]


def missing_activity_months(dated_passages, paragraphs):
    """Ask once for representative dated claims when the activity section again covers only one episode."""
    months = list(dict.fromkeys(p["date"][:7] for p in dated_passages if p["kind"] == "来源声称"))
    if len(months) < 2:
        return []
    text = " ".join(paragraphs)
    mentioned = {value[:7] for match in _DATE.finditer(text) if (value := _date_value(match))}
    for month in months:
        year, number = month.split("-")
        if year in text and re.search(rf"(?<!\d)0?{int(number)}\s*月", text):
            mentioned.add(month)
    if len(mentioned.intersection(months)) >= 2:
        return []
    return [m for m in months if m not in mentioned][:2]


def evidence_map(plan, rows):
    """Project the investigation from visible sources. Each dated entry quotes an actual passage."""
    by_id = {r["id"]: r for r in rows}
    timeline, seen = [], set()
    for row in rows:
        if role(row, plan) in ("background", "blocked", "lead"):
            continue
        for index, part in enumerate(row.get("passages", []), 1):
            for sentence in re.split(r"(?<=[。！？])|(?<=[.!?])\s+(?=[A-Z0-9])", part.get("text", "")):
                sentence = sentence.strip()
                if len(sentence) < 18:
                    continue
                match = _DATE.search(sentence)
                dated = _date_value(match) if match else ""
                key = (dated, re.sub(r"\s+", " ", sentence.casefold()))
                if not dated or key in seen:
                    continue
                seen.add(key)
                kind = "原文记载"
                if _DENIAL.search(sentence):
                    kind = "否认或澄清"
                elif _CLAIM.search(sentence) or part.get("attribution") == "reported_claim":
                    kind = "来源声称"
                elif _RESPONSE.search(sentence):
                    kind = "公开回应或通报"
                item = {"date": dated, "text": sentence, "evidence_id": row["id"], "passage": index, "kind": kind}
                if type(part.get("page")) is int and part["page"] > 0:
                    item["page"] = part["page"]
                if part.get("section"):
                    item["section"] = part["section"]
                timeline.append(item)
    objectives = []
    for obj in plan.get("search_objectives", []):
        selected = [
            r
            for r in rows
            if obj["id"] in r.get("objective_ids", [])
            and role(r, plan) not in ("blocked", "lead")
            and (role(r, plan) != "background" or obj["id"] == "identity")
        ]

        def origin(row):
            original = by_id.get(row.get("same_origin_as") or row.get("text_overlap_with"), row)
            return original.get("origin_url") or original.get("url") or original.get("record_id") or original["id"]

        objectives.append(
            {
                "id": obj["id"],
                "label": obj["label"],
                "evidence_ids": [r["id"] for r in selected],
                "origin_count": len({origin(r) for r in selected}),
            }
        )
    return {"objectives": objectives, "timeline": sorted(timeline, key=lambda x: x["date"])[:40]}
