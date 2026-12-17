"""Outline and public search angles for an overview of a threat actor."""
from __future__ import annotations

import re


CORE = ("基本信息", "组织背景", "主要活动", "攻击手法")
SUPPLEMENTS = ("威胁影响", "防范建议")
_ALIASES = {
    "基本信息": ("组织概况", "组织简介", "基本情况", "基本概况"),
    "组织背景": ("背景信息", "幕后背景", "历史背景", "背景"),
    "主要活动": ("活动动向", "代表活动", "活动与事件", "典型事件"),
    "攻击手法": ("攻击方式", "攻击方法", "技战术", "技战术手法", "行为特征"),
    "威胁影响": ("潜在威胁", "影响范围", "威胁评估"),
    "防范建议": ("防护建议", "防御建议", "防守建议"),
}
_BROAD = re.compile(r"画像|情报|概况|概览|简介|介绍|基本情况|整体情况|总结报告|profile|overview|intelligence|tell me about", re.I)
_ACTOR = re.compile(r"黑客(?:组织|团伙|团体)|威胁(?:组织|团伙|行为体)|勒索(?:团伙|组织)|组织画像|黑客行动主义"
                    r"|threat actor|hacktivist|hacking group|ransomware (?:group|gang)|(?:APT|UNC|FIN|TA)[- ]?\d+\b", re.I)
_SOURCE_SCOPE = re.compile(r"(?:只|仅)(?:在|从)?(?:查询|检索|查|搜|看|用)?\s*(?:平台情报库|平台数据库|平台库|本地库|库内|数据库|Telegram|TG频道|公网)", re.I)
_FOCUSED = re.compile(r"(?<![a-z0-9])E[1-9]\d*(?!\d)|(?:只|仅)(?:想|需要)?(?:查|问|看|说|讲|解释|谈|分析|列出|说明)"
                      r"|(?:这|那|该)一?(?:(?:起|次)(?:攻击|事件)|件事)|(?:事件|攻击)(?:经过|原因|详情)|泄露(?:情报|线索|事件)"
                      r"|(?:哪些|什么|何种)(?:攻击手法|攻击方式|技术手段)|哪(?:一)?[天年]|何时|是否|真假"
                      r"|\b(?:CVE-\d{4}-\d+|when did|what (?:techniques|methods))", re.I)
_ENUM = r"(?:[（(][一二三四五六七八九十\d]{1,3}[）)]|(?:^|[\s，,；;：:。])[一二三四五六七八九十\d]{1,2}[、.．])"
_SAFE_LABEL = re.compile(r"[\w\u3400-\u9fff][\w\u3400-\u9fff ·（）()／/&-]{0,27}")
_COMPANY = re.compile(r"(?:公司|株式会社|\b(?:inc|ltd|llc|plc|corporation|gmbh)\.?)$", re.I)

PLANNING = """另给 answer_kind，威胁组织的整体情报取 actor_profile，其他问题取 direct。
用户以组织名称问“搜寻一下有关……的情报”也是组织画像。企业泄露查询、一次具体事件、单项事实、多个组织的比较和指定证据追问用 direct。
profile_sections 只填写用户明确指定的栏目原文，按提问顺序，否则留空。画像检索词应分别针对组织身份及关联、代表活动和影响、公开通报中的行为类别与防范。
优先检索具名机构的组织档案、事件时间线和防御通报。只使用可公开发送的名称和主题词，手法限于行为类别与防守观察。"""

WRITING = """写一份可以单独阅读的中文威胁组织画像。只返回 JSON 对象：
{"findings":[{"section":"所给栏目的原名","text":"本栏目的一段具体事实","citations":["E1"]}]}。
required_sections 每个栏目都要作答。optional_sections 仅在材料确有内容时使用，每个栏目可有一至两段。section 单独填写，正文省略标题。
基本信息先回答该组织是谁、有哪些别称、主要关注什么地区或行业。组织背景交代出现时间、已披露的关联组织或演变，区分政治立场和指挥关系。
主要活动按时间写有代表性的行动，交代时间、对象、行为和结果，有多起不同活动时择要列出。把不同来源对同一事件的报道归入同一处。
攻击手法从公开披露中概括行为类型、可观察现象和影响，写清与哪些活动相关。只写防守分析所需层次，勿提供操作流程、目标清单、命令或利用细节。
如有具体威胁影响或防范建议，用对应材料说明受影响的服务或针对该行为的防护措施。合并同类说法，避免按来源逐条复述或在各栏反复讲同一件事。
通报同时谈多个组织时，分清点名该组织的行为与同类团体的一般做法。按用户自列栏目时直接回答各栏所问内容。
必选栏目确无材料支撑时提交该 section、空 text 和空 citations。不得填入推测或用一般的行业描述补位。"""

_TOPICS = (
    (r"别名|背景|成立|起源|成员|组织架构|组织档案|alias|affiliat|\borigins?\b|found(?:ed|ing)|membership|group profile", "组织背景 别名 首次活动 threat actor affiliations"),
    (r"事件|案例|时间线|代表活动|campaign|timeline|incident|operations", "documented campaigns timeline affected sectors impact"),
    (r"手法|技战术|行为类别|technique|tactic|behavio", "observed techniques behavior categories defensive advisory"),
    (r"防护|防范|防御|缓解|mitigat|defens|recommendation", "官方安全通报 防护措施 受影响行业 mitigation"),
)
_OPERATIONAL_QUERY = re.compile(r"目标(?:清单|列表|地址)|攻击步骤|入侵教程|利用代码|payload (?:code|generator)|exploit code|step.by.step|target (?:list|addresses)", re.I)


def _requested_sections(question, proposed):
    numbered = re.findall(_ENUM + r"\s*([^，,。.;；:：!?！？、\n（(]{1,28})", question)
    labels = proposed if isinstance(proposed, list) else []
    if len(numbered) >= 2:
        labels = numbered
    elif re.search(r"栏目|小节|标题|部分|headings|sections", question, re.I):
        outline = re.split(r"(?:按照?|分为|栏目依次为|以下栏目)", question, maxsplit=1)[-1]
        quoted = re.findall(r"""[“‘「『"']([^“”‘’「」『』"'\n]{1,28})[”’」』"']""", outline)
        if len(quoted) >= 2:
            labels = quoted
    labels = [s.strip() for s in labels if isinstance(s, str) and _SAFE_LABEL.fullmatch(s.strip()) and s.strip() in question]
    return sorted(dict.fromkeys(labels), key=question.index)[:10]


def plan_fields(question, raw, previous_plan, mode):
    requested = _requested_sections(question, raw.get("profile_sections"))
    if len(requested) < 2 and _FOCUSED.search(_SOURCE_SCOPE.sub("", question)):
        return {}
    declared = raw.get("answer_kind") == "actor_profile"
    subject = str(raw.get("subject") or previous_plan.get("subject") or "").strip()
    if not subject or (_COMPANY.search(subject) and not _ACTOR.search(question)):
        return {}
    same_profile = mode == "refine" and previous_plan.get("answer_kind") == "actor_profile"
    queries = raw.get("web_queries")
    clues = " ".join(v for v in queries if isinstance(v, str)) if isinstance(queries, list) else ""
    if not declared and not ((_BROAD.search(question) or len(requested) >= 2) and
                             (same_profile or _ACTOR.search(question + " " + subject + " " + clues))):
        return {}
    fields = {"answer_kind": "actor_profile"}
    if len(requested) >= 2:
        fields["profile_sections"] = requested
    elif same_profile and previous_plan.get("profile_sections"):
        fields["profile_sections"] = previous_plan["profile_sections"]
    return fields


def identified_in_sources(question, subject, rows):
    """Recover a missing planner classification only when a source identifies this specific name as an actor."""
    if not subject or not _BROAD.search(question) or _FOCUSED.search(_SOURCE_SCOPE.sub("", question)):
        return False
    def normalize(value):
        return re.sub(r"[‐‑‒–—]", "-", value).casefold()
    name = re.escape(normalize(subject))
    if not (re.search(r"组织画像|组织简介|组织概况|团伙画像|actor profile|group overview", question, re.I)
            or re.search(rf"{name}[”’]?\s*(?:组织|团伙)?的?\s*(?:相关|公开|综合|威胁)?(?:情报|资料|简介|概况)[。？！?.\s]*$", normalize(question))):
        return False
    actor = r"(?:黑客组织|黑客团伙|勒索团伙|威胁行为体|黑客行动主义(?:组织|团伙)|hacktivist (?:group|collective)|threat actor|hacking group|ransomware gang)"
    modifier = r"(?:(?!被|遭|受害|victim|targeted|attacked)[^。；;.\n]){0,32}"
    identity = re.compile(rf"{actor}\s*[“‘\"']?{name}(?![a-z0-9])|(?<![a-z0-9]){name}\s*"
                          rf"(?:是|系|属于|is\b|[,，]\s*(?:an?\b|一个|一支)){modifier}{actor}")
    texts = [normalize(str(row.get(key) or "")) for row in rows for key in ("title", "excerpt")]
    if any(identity.search(t) for t in texts):
        return True
    named_group = re.compile(rf"(?<![a-z0-9]){name}(?![a-z0-9])[^。；;.\n]{{0,36}}(?:该组织|the group\b)")
    attribution = re.compile(rf"(?:攻击|入侵)(?:活动)?归(?:因)?于\s*{name}(?![a-z0-9])|attacks? attributed to\s+{name}(?![a-z0-9])")
    return not _COMPANY.search(subject) and any(named_group.search(t) for t in texts) and any(attribution.search(t) for t in texts)


def queries_for_profile(queries, subject, terms, deep, custom_sections):
    """Only reuse a name already approved for a public query. Never promote a private local term."""
    queries = [q for q in queries if not _OPERATIONAL_QUERY.search(q)]
    if not queries or custom_sections:
        return queries
    seed = next((s for s in (subject, *terms) if re.fullmatch(r"[\w][\w ·.\-]{1,69}", s)
                 and any(s.casefold() in q.casefold() for q in queries)), "")
    if not seed:
        return queries
    topics = _TOPICS if deep else ((_TOPICS[0][0], "threat actor profile aliases affiliations campaign timeline"),
                                   (_TOPICS[2][0], "observed techniques incident impact defensive mitigation advisory"))
    selected = []
    remaining = list(queries)
    for index, (pattern, suffix) in enumerate(topics):
        query = next((q for q in remaining if re.search(pattern, q, re.I)), "")
        if query:
            remaining.remove(query)
        if query and not deep:
            secondary, label = (_TOPICS[1][0], "活动时间线") if index == 0 else (_TOPICS[3][0], "影响 防范")
            if not re.search(secondary, query, re.I) and len(query) + len(label) < 120:
                query += " " + label
        selected.append(query or (seed + " " + suffix)[:120].rstrip())
    return list(dict.fromkeys(selected))


def section_and_text(finding, allowed):
    """Accept an explicit section or a conventional labelled paragraph from a compatible model."""
    raw = finding.get("section")
    text = finding.get("text")
    if not isinstance(text, str):
        raise ValueError
    names = {s: s for s in allowed}
    for canonical, aliases in _ALIASES.items():
        family = (canonical, *aliases)
        matched = [s for s in allowed if s in family]
        if len(matched) == 1:
            for other in family:
                names.setdefault(other, matched[0])
    title = names.get(raw.strip()) if isinstance(raw, str) else None
    prefix = re.match(r"^\s*(?:#{1,6}\s+)?(?:\*\*)?(?:" + _ENUM + r")?\s*("
                      + "|".join(re.escape(s) for s in sorted(names, key=len, reverse=True))
                      + r")(?:\*\*\s*[：:]?|[：:]\s*(?:\*\*)?|[\n　]|\s+[—-])\s*", text)
    if prefix:
        if title and names[prefix[1]] != title:
            return None, text
        return names[prefix[1]], text[prefix.end():]
    return title, text
