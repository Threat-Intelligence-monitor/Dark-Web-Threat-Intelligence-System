"""Bounded public research by intelligence question. Only approved queries and public source URLs leave the process."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, wait
from copy import deepcopy
from dataclasses import dataclass
from datetime import datetime
from ipaddress import ip_address
import re
from threading import Event, Lock
from time import monotonic
from unicodedata import normalize
from urllib.parse import unquote, urlsplit

from darkweb_collector import ai_providers as wire
from darkweb_collector.ai_actor_profile import _OPERATIONAL_QUERY
from darkweb_collector.ai_provider_settings import ProviderError
from darkweb_collector.telegram_monitoring import redact_text


_MAX_SECONDS = 330
_WORKERS = 4
_STAGES = (("discover", "分项公开检索"), ("followup", "缺口补查"), ("verify", "原始出处与独立佐证"))
_PRIVATE_QUERY = re.compile(
    r"://|@|\\|\.(?:onion|i2p)\b|(?:^|\D)(?:\d{1,3}\.){3}\d{1,3}(?:\D|$)|\d{10,}|\[已隐藏|\[REDACTED|"
    r"\b(?:cookie|authorization|token|api[_-]?key|password|session)\s*[:=]|"
    r"\b(?:inurl|allinurl):|filetype:(?:sql|db|csv|zip)|攻击命令|(?:样本|凭据|密码)(?:包)?(?:购买|下载)|"
    r"(?:购买|求购|下载).{0,9}(?:权限|账号|凭据|泄露样本)|"
    r"\b(?:buy|purchase|download)\s+(?:access|credentials|leaked (?:data|samples))\b", re.I)
_BLOCKED = re.compile(r"access denied|just a moment|checking your browser|verify (?:that )?you are human|captcha|"
                      r"登录后(?:可见|查看)|安全验证中|请求被拦截|WAF\s*拦截|请输入验证码|人机验证|访问被拒绝|页面不存在|404 not found", re.I)
_BACKGROUND = re.compile(r"privacy[ -](?:policy|notice)|terms of (?:use|service)|cookie policy|about us|contact us|"
                         r"隐私(?:权)?(?:政策|条款|声明)|个人信息保护政策|网站使用条款|公司简介|联系我们", re.I)
_MARKET = re.compile(r"^(?:\W*(?:WTS|WTB)\b|\s*(?:出售|求购|购买).{0,16}(?:权限|账号|凭证))|"
                     r"(?:提取凭据|样本下载|download (?:leaked )?(?:records|credentials))\s*[:：]", re.I)
_BAD_PATH = re.compile(r"/(?:login|signin|captcha|admin|\.git|\.env|cgi-bin|cdn-cgi/challenge[^/]*)(?:/|$)", re.I)
_FACETS = {key: re.compile(pattern, re.I) for key, pattern in {
    "identity": r"别名|身份|归属|关联团体|成员|自称|成立|又称|背景|法人|注册|主体名称|alias|identit|affiliat|attribut|also known|originated|registered name|operated by|formed in",
    "activity": r"活动|事件|袭击|攻击|宣称|行动|首次出现|发生|incident|campaign|timeline|attack|claimed|first seen",
    "timeline": r"经过|时间线|事发|随后|次日|直至|timeline|chronolog|later that|subsequently|first seen|"
                r"(?:[12]\d{3}年\d{1,2}月|(?:jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|jun[e]?|jul[y]?|aug(?:ust)?|sept?(?:ember)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?) \d{4})",
    "impact": r"影响|损失|中断|受损|恢复|停产|停运|波及|受影响|impact|outage|disrupt|restor|interrupt|affected|lost access|loss of service",
    "defense": r"防护|防范|防御|缓解|建议|补丁|隔离|权限复核|defen[cs]|mitigat|recommend|remediat|patch",
    "response": r"回应|证实|否认|澄清|公告|监管|未发现|通知客户|response|confirmed (?:that|the|it|an? |no)|"
                r"deni(?:al|ed)|statement|regulat|notified|independent(?:ly)? (?:corroborat|verif|assess)",
    "disclosure": r"披露|首发|公开通报|发帖|公开声称|首次发现|disclos|first report|publicly report|announc|posted|published",
    "behavior": r"行为类别|手法|行为特征|观察到|未经授权|拒绝服务|破坏可用性|behavio|technique|observed|pattern|unauthori[sz]ed|denial of service|defacement",
}.items()}
_COMMON = set("official public search news source sources notice statement information report reports article about facts the and for latest related info "
              "security company corporation organization organisation group threat actor data research subject 公开 官方 最新 报道 通报 资料 线索 检索 情况 是否 新闻".split())
_ANAPHORA = re.compile(r"该(?:组织|公司|企业|机构|团体|事件)|本(?:公司|机构)|其(?:成员|行动|活动|影响)|"
                       r"^(?:the (?:group|operator|company|organization|firm)|it |we |they )", re.I)
_STOPS = {
    "no_public_queries": "没有可公开发送的检索词，未发起搜索", "unavailable": "所选公网检索服务未就绪",
    "covered": "各调查项已取得可归属的材料", "no_progress": "本次补查没有新增可归属的出处或内容",
    "no_alternatives": "已用完可公开查询的不同角度及待核文献", "budget": "已达到本次查询请求上限",
    "selection_limit": "已达到返回材料上限，部分调查项尚缺可展示的依据",
    "stage_limit": "已完成最多两次缺口补查", "deadline": "已达到公网检索时限", "cancelled": "本次检索已停止",
    "authentication_error": "服务商拒绝鉴权或访问", "quota_exhausted": "服务商额度不足", "rate_limited": "服务商限制了请求频率",
    "content_filter": "服务商因内容审核停止", "refused": "服务商拒绝完成核查",
    "server_error": "公网服务报告服务器错误", "provider_error": "未取得可核验的成功响应",
    "progress_error": "阶段进度未能保存，已停止后续查询",
}


def _norm(value):
    return " ".join(normalize("NFKC", value).casefold().split())


def _fingerprint(value):
    return re.sub(r"[\W_]+", "", _norm(value))


def _document_url(value, keys):
    url = wire._public_page_url(value, keys)
    if not url:
        return ""
    parts = urlsplit(url)
    decoded = unquote(url)
    if _BAD_PATH.search(unquote(parts.path)) or redact_text(decoded, limit=4096) != decoded:
        return ""
    try:
        ip_address(parts.hostname)
    except ValueError:
        return url
    return ""  # Search public publications, not a device or service address.


def _publisher(url):
    parts = urlsplit(url).hostname.removeprefix("www.").split(".")
    size = 3 if len(parts[-1]) == 2 and len(parts) >= 3 and parts[-2] in ("com","org","net","edu","gov","ac","co","go") else 2
    return ".".join(parts[-size:])


def public_query(value, keys=()):
    """Return an eligible public query, or an empty string; never substitute private local terms."""
    if not isinstance(value, str) or not 1 < len(value.strip()) <= 160 or not value.isprintable():
        return ""
    query = " ".join(value.split())
    normalized = normalize("NFKC", query)
    if (normalized.isdecimal() or _PRIVATE_QUERY.search(normalized) or _OPERATIONAL_QUERY.search(normalized) or redact_text(query) != query
            or any(isinstance(key, str) and key and key in query for key in keys) or not any(c.isalnum() for c in query)):
        return ""
    return query


def _objectives(plan, keys):
    approved = {}
    public = plan.get("web_queries")
    for value in public[:32] if isinstance(public, list) else ():
        if query := public_query(value, keys):
            approved.setdefault(_norm(query), query)
    raw = plan.get("search_objectives")
    if not isinstance(raw, list) or not raw:
        raw = [{"id": "Q1", "queries": list(approved.values())}]
    goals = {}
    for i, entry in enumerate(raw[:16]):
        if not isinstance(entry, dict):
            continue
        oid = entry.get("id")
        if not isinstance(oid, str) or not re.fullmatch(r"[\w-]{1,32}", oid) or any(key and key in oid for key in keys):
            oid = "Q" + str(i + 1)
        values = entry.get("queries")
        queries = [approved[_norm(q)] for q in values[:32] if isinstance(q, str) and _norm(q) in approved] if isinstance(values, list) else []
        goals[oid] = list(dict.fromkeys([*goals.get(oid, ()), *queries]))
    return goals


def _words(value):
    result = set()
    for word in re.findall(r"[a-z][a-z0-9-]{2,}|[\u3400-\u9fff]{2,}", _norm(value)):
        if word.isascii():
            if word not in _COMMON:
                result.add(word)
        else:
            result.update(word[i:i+2] for i in range(len(word) - 1))
    return result.difference(_COMMON)


@dataclass
class _Job:
    query: str
    objectives: tuple
    links: tuple = ()
    sent: bool = False
    skipped: str = ""


def _refusal(reply):
    """Recognize typed service stops. Error messages and model reasoning never become progress text."""
    if not isinstance(reply, dict):
        return ""
    _, reason = wire._deepseek_outcome(reply)
    if reason in ("content_filter", "refused", "server_error", "cancelled"):
        return reason
    if reply.get("stop_reason") == "refusal":
        return "refused"
    for choice in reply.get("choices") or ():
        if not isinstance(choice, dict):
            continue
        if choice.get("finish_reason") == "content_filter":
            return "content_filter"
        if isinstance(choice.get("message"), dict) and choice["message"].get("refusal"):
            return "refused"
    return ""


def _task_list(goals, pending, seen, seeds, quota, stage):
    """Round-robin across unresolved questions before spending a second slot on any one question."""
    members = {}
    for oid, queries in goals.items():
        for q in queries:
            members.setdefault(q, []).append(oid)
    jobs = []
    def add(q, owners, links=()):
        key = (_norm(q), tuple(urlsplit(link).hostname for link in links))
        if len(jobs) < quota and key not in seen:
            jobs.append(_Job(q, tuple(owners), links))
            seen.add(key)
    ordered = [oid for oid in pending if goals[oid]]
    reserve = set()
    if stage == "discover":
        for oid in ordered:
            variants = goals[oid]
            if len(variants) > 1 and not reserve.intersection(variants):
                spare = next((q for q in reversed(variants) if all(
                    any(other != q and other not in reserve for other in goals[g]) for g in members[q])), None)
                if spare is not None:
                    reserve.add(spare)
    if stage != "discover":
        # Reserve a minority of follow-up slots for a specific new lead even when other approved
        # terms remain. A remaining slot can still seek an independent publisher.
        for oid in ordered:
            if len(jobs) >= max(1, quota // 3):
                break
            for link in seeds.get(oid, ())[:2]:
                before = len(jobs)
                add(goals[oid][0], (oid,), (link,))
                if len(jobs) > before:
                    break
    for i in range(max((len(goals[oid]) for oid in ordered), default=0)):
        for oid in ordered:
            if i < len(goals[oid]):
                q = goals[oid][i]
                if q not in reserve:
                    add(q, [g for g in members[q] if g in ordered])
        if len(jobs) == quota:
            break
    # If the approved wording is exhausted, a previously returned public primary URL permits
    # one different, directed verification. Never feed titles, snippets or local records back.
    if stage != "discover" and len(jobs) < quota:
        for oid in ordered:
            for url in seeds.get(oid, ())[:2]:
                add(goals[oid][0], (oid,), (url,))
    return jobs


def _run_query(settings, job, stage, window, profile, deadline, stopped, gate, active):
    observations = {}
    links = list(job.links)
    verifying = bool(links) or stage == "verify"
    phase = "verify" if verifying else "discover"
    rejection = ""
    def request(url, headers, payload, service, *, timeout, **options):
        nonlocal rejection
        with gate:
            remaining = deadline - monotonic()
            job.skipped = ("aborted" if stopped.is_set() else "deadline" if remaining <= 0 else
                           "cancelled" if active is not None and not active() else "")
            if job.skipped:
                raise ProviderError("本次检索已停止")
            job.sent = True
        result = wire._request_json(url, headers, payload, service, timeout=min(timeout, remaining), **options)
        rejection = _refusal(result)
        if rejection:
            stopped.set()
        return result

    leads = []
    try:
        if settings.web_provider == "exa":
            query = job.query + (" site:" + urlsplit(links[0]).hostname if links else "")
            rows = wire.search_web(settings, query, limit=5, request_json=request, **window)
            step = dict(status="ok" if rows else "empty", searches=1, opened=0, finds=0, citations=len(rows))
        elif settings.web_provider in ("openai", "deepseek"):
            url, params = wire._web_request_input(settings, [job.query], window["start_date"], window["end_date"], 5)
            if links:
                params["prior_public_urls"] = links
            scope = wire._profile_instructions(phase) if profile else wire._RESEARCH_RULES
            instruction = ("仅核对本次公开检索词所问的事实。优先直接发布的通报、当事方回应和独立调查，"
                           "仅引用实际支持该问题的原文或摘要。不探测系统，不索取访问权限、凭据或泄露数据。无法找到依据时如实说明。")
            if links:
                instruction += "给出的普通文献链接仅供本次原文核对，不能凭链接推定事实。"
            budget = settings.deepseek_verify_max_output_tokens if settings.web_provider == "deepseek" and verifying else 4096
            rows, step, _, leads = wire._research_responses_round(
                settings, url, params, instruction + scope, label="分项公开核查", budget=1, verify=verifying,
                actor_profile=profile, date_observations=observations, output_limit=budget, request_json=request, return_leads=True)
        else:
            from darkweb_collector import ai_web_china, ai_web_global
            adapter = ai_web_china if settings.web_provider in ai_web_china.PROVIDERS else ai_web_global
            options = {"directory_verified": True} if settings.web_provider == "ark" else {}
            rows, step = adapter.search_round(settings, [job.query], phase=phase, prior_urls=links, limit=5,
                                               request_json=request, date_observations=observations, actor_profile=profile,
                                               single_query=True, **window, **options)
    except ProviderError as exc:
        rows, step = [], dict(status="error", counts_known=False, termination_reason=wire._web_error_reason(exc))
    except Exception:
        rows, step = [], dict(status="error", counts_known=False, termination_reason="provider_error")
    if rejection:
        rows, leads = [], []
        step.update(status="error", termination_reason=rejection)
    if step["status"] == "error":
        stopped.set()  # Prevent any waiting worker from dispatching after a definitive rejection.
    return rows, step, leads, observations


class _Evidence:
    def __init__(self, plan, goals, keys):
        self.keys, self.goals = keys, goals
        self.rows, self.dates, self.signatures = {}, {}, {}
        self.seeds = {oid: [] for oid in goals}
        self.window = (plan.get("start_date") or "", plan.get("end_date") or "")
        self.profile = plan.get("answer_kind") == "actor_profile"
        previous = plan.get("_prior_public_urls")
        self.baseline = {_document_url(u, keys) for u in previous[:128]} if isinstance(previous, (list, tuple)) else set()
        public = _norm(" ".join(q for qs in goals.values() for q in qs))
        self.names = {_norm(t) for t in (plan.get("subject"), *(plan.get("terms") or []))
                      if isinstance(t, str) and len(t.strip()) >= 2 and _norm(t) in public}
        self.signals = {}
        for oid, queries in goals.items():
            topic = _norm(" ".join(queries))
            for name in self.names:
                topic = topic.replace(name, " ")
            self.signals[oid] = (_words(topic), [pattern for pattern in _FACETS.values() if pattern.search(topic)])
        if len(self.signals) > 1:
            shared = set.intersection(*(words for words, _ in self.signals.values()))
            for words, _ in self.signals.values():
                words.difference_update(shared)

    def mentions_subject(self, text):
        if not self.names:
            return True
        plain, compact = _norm(text), _fingerprint(text)
        for name in self.names:
            if (name.isascii() and len(name) <= 3):
                if re.search(r"(?<![a-z0-9])" + re.escape(name) + r"(?![a-z0-9])", plain):
                    return True
            elif name in plain or (len(name) >= 4 and _fingerprint(name) in compact):
                return True
        return False

    def supports(self, oid, text, extracted_words):
        if oid in _FACETS:
            # Purpose has priority over incidental shared query words. A press response,
            # for example, can be relevant while offering no evidence of operational impact.
            return bool(_FACETS[oid].search(text) or oid == "response" and _FACETS["defense"].search(text))
        words, facets = self.signals[oid]
        if not words and not facets:
            return len(self.goals) == 1 and self.mentions_subject(text)
        return any(p.search(text) for p in facets) or bool(words.intersection(extracted_words))

    def day_state(self, published):
        if not any(self.window):
            return "inside"
        stamp = wire._source_date(published)
        if not stamp:
            return "unknown"
        day = stamp if len(stamp) == 10 else datetime.fromisoformat(stamp).astimezone(wire._SHANGHAI).date().isoformat()
        return "outside" if ((self.window[0] and day < self.window[0]) or (self.window[1] and day > self.window[1])) else "inside"

    def remember_link(self, oid, url):
        if (url := _document_url(url, self.keys)) and url not in self.seeds[oid]:
            self.seeds[oid].append(url)
            self.seeds[oid].sort(key=lambda link: link in self.baseline)
            del self.seeds[oid][8:]

    def add(self, item, owners, observed):
        if not isinstance(item, dict):
            return 0, 0
        url = _document_url(item.get("url"), self.keys)
        if not url:
            return 0, 0
        title, excerpt = (item.get(k) if isinstance(item.get(k), str) else "" for k in ("title", "excerpt"))
        if _BLOCKED.search(title) or _BLOCKED.search(excerpt[:180]) or _MARKET.search(title):
            return 0, 0
        background = bool(_BACKGROUND.search(title) or re.search(r"/(?:privacy-policy|terms-of-service)(?:/|$)", urlsplit(url).path, re.I))
        if background:
            owners = [oid for oid in owners if oid == "identity"]
            if not owners:
                return 0, 0
        def clean(value, limit):
            for key in self.keys:
                if key:
                    value = value.replace(key, "[已隐藏]")
            return redact_text(value, limit=limit)
        title, excerpt = clean(title, 300), clean(excerpt, 1200)
        excerpts = {}
        supplied = item.get("profile_excerpts")
        for kind, parts in supplied.items() if isinstance(supplied, dict) else ():
            for part in parts[:4] if isinstance(parts, (tuple, list)) else ():
                if isinstance(part, str):
                    wire._add_profile_excerpt(excerpts, kind, clean(part, 800))
        doc = _norm(title+" "+excerpt+" "+urlsplit(url).hostname)
        if not self.mentions_subject(doc):
            return 0, 0
        relevant, supported = [], []
        passages = [excerpt, *(part for values in excerpts.values() for part in values)]
        body = _norm(" ".join(passages))
        body_words, all_words = _words(body), _words(doc)
        for oid in owners:
            if self.supports(oid, body, body_words):
                supported.append(oid)
                relevant.append(oid)
            elif self.supports(oid, doc, all_words):
                relevant.append(oid)
        if not relevant:
            return 0, 0
        stamps = self.dates.setdefault(url, set())
        stamps.update(observed.get(url, ()))
        if stamp := wire._source_date(item.get("published_at")):
            stamps.add(stamp)
        published = wire._agreed_date(stamps)
        before = self.rows.get(url)
        known_date = (before or {}).get("published_at")
        if before:
            before["published_at"] = published
        if self.day_state(published) == "outside":
            return 0, 0
        title_key = _fingerprint(title)
        facts = set()
        for passage in passages:
            signature = _fingerprint(passage)
            if len(signature) >= 14 and signature != title_key and any(
                    self.supports(oid, _norm(passage), _words(passage)) for oid in supported):
                facts.add(signature)
        substantive = bool(facts and item.get("excerpt_kind") != "title")
        for oid in relevant:
            self.remember_link(oid, url)
        fresh = facts.difference(self.signatures)
        if substantive and not before and not fresh:
            origins = {self.signatures[fact] for fact in facts}
            if len(origins) == 1:
                original = self.rows[next(iter(origins))]
                original["objective_ids"] = list(dict.fromkeys(original["objective_ids"] + supported))
            return 0, 0
        ids = list((before or {}).get("objective_ids", ()))
        lead_ids = list(dict.fromkeys([*(before or {}).get("lead_objective_ids", ()), *relevant]))
        row = dict(url=url, title=title, excerpt=excerpt, excerpt_kind=item.get("excerpt_kind","title"), published_at=published)
        if item.get("inspected"):
            row["inspected"] = True
        if excerpts:
            row["profile_excerpts"] = excerpts
        # A previously visible URL is not a newly discovered source. Keep its current passage
        # for snapshot comparison; a URL alone cannot establish a change in its historic text.
        new_facts = len(fresh) if substantive and (url not in self.baseline or before is not None) else 0
        better = substantive and before and ((item.get("inspected") and not before.get("inspected")) or (published and not known_date))
        if substantive:
            for fact in facts:
                self.signatures.setdefault(fact, url)
            ids = list(dict.fromkeys(ids + supported))
        else:
            row.update(excerpt="", excerpt_kind="title")
            row.pop("profile_excerpts", None)
        if before:
            row = wire._research_sources([row, before] if substantive else [before, row], 1, actor_profile=True)[0]
            if not self.profile:
                parts = row.get("profile_excerpts", {}).get(row.get("excerpt_kind"), ())
                if len(parts) > 1:
                    row["excerpt"] = " … ".join(p[:1100 // len(parts)] for p in parts)
        row.update(objective_ids=ids, lead_objective_ids=lead_ids,
                   evidence_role=("background" if background else "evidence") if ids else "lead", published_at=published)
        self.rows[url] = row
        return int(before is None and substantive and url not in self.baseline), new_facts or int(bool(better))

    def coverage(self, selected=None):
        rows = self.rows.values() if selected is None else selected
        covered, pending, stats = [], [], []
        for oid in self.goals:
            associated = [r for r in rows if oid in r["objective_ids"]]
            within = [r for r in associated if self.day_state(r.get("published_at")) == "inside"]
            hosts = {_publisher(r["url"]) for r in within}
            checked = any(r.get("inspected") and r.get("excerpt_kind") in ("highlight", "text") and
                          (re.search(r"\.gov(?:\.|$)", urlsplit(r["url"]).hostname) or
                           re.search(r"联合通报|本(?:公司|机构|中心|局)|official (?:statement|advisory)|joint advisory", r["title"]+" "+r["excerpt"], re.I))
                          for r in within)
            sufficient = len(hosts) >= 2 or checked
            (covered if sufficient else pending).append(oid)
            stats.append({"id": oid, "status": "evidenced" if sufficient else "partial" if associated or self.seeds[oid] else "gap",
                          "sources": len(within)})
        return covered, pending, stats

    def select(self, limit):
        rows = [r for r in self.rows.values() if self.day_state(r.get("published_at")) != "outside"]
        ranked = wire._research_sources(rows, len(rows), actor_profile=self.profile)
        ranked.sort(key=lambda r: (not r["objective_ids"], self.day_state(r.get("published_at")) != "inside", r["url"] in self.baseline))
        selected = []
        _, pending, _ = self.coverage()
        for round_number in range(2):
            for oid in self.goals:
                hosts = {_publisher(r["url"]) for r in selected if oid in r["objective_ids"]}
                if len(hosts) >= 2:
                    continue
                row = next((r for r in ranked if oid in r["objective_ids"] and _publisher(r["url"]) not in hosts), None)
                if row:
                    selected.append(row)
            if round_number == 0:
                # A cited PDF or article without a usable snippet must still reach the separate
                # original-document reader when an objective lacks substantive evidence.
                for oid in pending:
                    leads = [r for r in ranked if oid in r["lead_objective_ids"] and oid not in r["objective_ids"] and r not in selected]
                    if leads:
                        selected.append(min(leads, key=lambda r: not urlsplit(r["url"]).path.lower().endswith(".pdf")))
        return (selected + [r for r in ranked if r not in selected])[:limit]


def objectives_for_passages(plan, row):
    """Assign real document passages to all the questions they address, regardless of the discovery query."""
    goals = _objectives(plan, ())
    eligible = _Evidence(plan, goals, ())
    title = row.get("title") or ""
    if _BLOCKED.search(title) or not _document_url(row.get("url"), ()):
        return []
    scoped = [oid for oid in goals if oid == "identity" or not _BACKGROUND.search(title)]
    texts = [_norm(part["text"]) for part in (row.get("passages") or [])[:32]
             if isinstance(part, dict) and isinstance(part.get("text"), str) and len(_fingerprint(part["text"])) >= 14]
    contextual = eligible.mentions_subject(title) or any(eligible.mentions_subject(text) for text in texts)
    matched = set()
    for text in texts:
        if (_BLOCKED.search(text[:180]) or not eligible.mentions_subject(text) and not (contextual and _ANAPHORA.search(text))):
            continue
        words = _words(text)
        matched.update(oid for oid in scoped if eligible.supports(oid, text, words))
    return [oid for oid in scoped if oid in matched]


def research(settings, plan, limit=32, *, active=None, progress=None):
    """Plan one discovery and at most two gap-driven rounds. No local contents enter public requests."""
    keys = (settings.api_key, settings.web_api_key)
    goals = _objectives(plan, keys)
    priorities = plan.get("_priority_objectives") or []
    priority = {oid for oid in priorities if isinstance(oid, str) and oid in goals} if isinstance(priorities, (list, tuple)) else set()
    evidence = _Evidence(plan, goals, keys)
    window = {name: plan.get(name) or None for name in ("start_date", "end_date")}
    budget = max(1, min(32, int(settings.deep_search_query_limit)))
    deadline, seen, steps, total = monotonic() + _MAX_SECONDS, set(), [], 0
    stopped, gate = Event(), Lock()
    pool = ThreadPoolExecutor(max_workers=_WORKERS, thread_name_prefix="ai-public-search")
    def running():
        if active is None:
            return True
        try:
            return bool(active())
        except Exception:
            return False
    def interrupted():
        return "cancelled" if not running() else "deadline" if monotonic() >= deadline else ""
    try:
        reason = interrupted()
        if not reason and not any(goals.values()):
            reason = "no_public_queries"
        if not reason and not settings.web_configured:
            reason = "unavailable"
        if not reason and settings.web_provider not in ("deepseek", "openai", "exa"):
            from darkweb_collector.ai_model_catalog import verify_native_capability
            try:
                verify_native_capability(settings)
            except ProviderError as exc:
                reason = wire._web_error_reason(exc)
        for index, (stage, label) in enumerate(_STAGES):
            reason = reason or interrupted()
            _, pending, _ = evidence.coverage()
            pending.sort(key=lambda oid: (oid not in priority, sum(oid in r["objective_ids"] for r in evidence.rows.values())))
            left = budget - total
            quota = min(16 if not index else 8, (left + 1) // 2 if index < 2 else left)
            jobs = [] if reason else _task_list(goals, pending, seen, evidence.seeds, quota, stage)
            step = dict(stage=stage, label=label, status="empty", queries_sent=0, searches=0, opened=0, finds=0,
                        citations=0, new_sources=0, new_evidence=0)
            if not jobs:
                reason = reason or "no_alternatives"
                if steps:
                    steps[-1].update(stop_reason=reason, note=_STOPS[reason])
                    break
            cited, had_partial, cursor = set(), False, 0
            while cursor < len(jobs) and not reason:
                reason = interrupted()
                if reason:
                    break
                width = 1 if total == 0 and cursor == 0 else _WORKERS
                wave = jobs[cursor:cursor + width]
                cursor += len(wave)
                futures = [pool.submit(_run_query, settings, job, stage, window, evidence.profile, deadline, stopped, gate, running) for job in wave]
                unfinished = set(futures)
                while unfinished and not reason:
                    remaining = max(0, deadline - monotonic())
                    _, unfinished = wait(unfinished, timeout=min(1, remaining) if active is not None else remaining)
                    reason = interrupted()
                if unfinished:
                    stopped.set()
                    step["counts_known"] = False
                for job, future in zip(wave, futures):
                    if future in unfinished:
                        future.cancel()
                        continue
                    found, result, leads, observations = future.result()
                    if job.skipped:
                        if job.skipped != "aborted":
                            reason = reason or job.skipped
                        continue
                    for metric in ("searches", "opened", "finds"):
                        step[metric] += result.get(metric, 0)
                    if result.get("counts_known") is False or result["status"] == "error" and result.get("response_status") in (None,"unknown"):
                        step["counts_known"] = False
                    for oid in job.objectives:
                        for link in leads:
                            evidence.remember_link(oid, link)
                    for item in found:
                        ns, nf = evidence.add(item, job.objectives, observations)
                        step["new_sources"] += ns
                        step["new_evidence"] += nf
                        canonical = wire._public_page_url(item.get("url"), keys)
                        if canonical in evidence.rows and evidence.rows[canonical]["objective_ids"]:
                            cited.add(canonical)
                    had_partial |= result["status"] in ("error", "partial")
                    if result["status"] == "error" and not reason:
                        reported = result.get("termination_reason")
                        reason = reported if reported in _STOPS else "provider_error"
                reason = interrupted() or reason
            step["queries_sent"] = sum(job.sent for job in jobs)
            total += step["queries_sent"]
            covered, pending, stats = evidence.coverage()
            step.update(citations=len(cited), covered_objective_ids=covered, pending_objective_ids=pending, objective_coverage=stats)
            if reason:
                step["status"] = "partial" if evidence.rows else "error"
            else:
                step["status"] = "partial" if had_partial or pending and evidence.rows else "ok" if cited else "empty"
                if not pending:
                    reason = "covered"
                elif index and not step["new_evidence"] and not step["new_sources"]:
                    reason = "no_progress"
                elif total >= budget:
                    reason = "budget"
                elif index == 2:
                    reason = "stage_limit"
            if reason:
                step.update(stop_reason=reason, note=_STOPS[reason])
            steps.append(step)
            if progress is not None and running():
                count = sum(evidence.day_state(row.get("published_at")) != "outside" for row in evidence.rows.values())
                try:
                    progress(deepcopy(steps), count)
                except Exception:
                    reason = "progress_error"
                    step.update(status="partial" if evidence.rows else "error", stop_reason=reason, note=_STOPS[reason])
            if reason:
                break
    finally:
        stopped.set()
        pool.shutdown(wait=False, cancel_futures=True)
    selected = evidence.select(max(1, min(32, int(limit))))
    covered, pending, stats = evidence.coverage(selected)
    last = steps[-1]
    last.update(covered_objective_ids=covered, pending_objective_ids=pending, objective_coverage=stats)
    if last.get("stop_reason") == "covered" and pending:
        last.update(status="partial", stop_reason="selection_limit", note=_STOPS["selection_limit"])
    return selected, steps
