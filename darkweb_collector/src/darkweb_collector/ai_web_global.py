"""Single-request, source-attributed web search on official model APIs."""
from __future__ import annotations

from datetime import datetime
import json
import re
from urllib.parse import unquote, urlsplit

from darkweb_collector import ai_providers as wire
from darkweb_collector.ai_provider_settings import ProviderError


_ENDPOINTS = {
    "anthropic": "https://api.anthropic.com/v1/messages",
    "xai": "https://api.x.ai/v1/responses",
    "mistral": "https://api.mistral.ai/v1/conversations",
    "openrouter": "https://openrouter.ai/api/v1/chat/completions",
    "perplexity": "https://api.perplexity.ai/v1/agent",
}
_PHASES = {
    "standard": ("公网检索", "检索公开主题，优先原始资料。", 1),
    "discover": ("检索公开线索", "用主体公开别名、中英文关键词从不同角度寻找具体事件及首发来源。", 2),
    "verify": ("回查原文与独立来源", "核对已引用的公开页面，再找其他发布主体的具体披露、独立报道及反证。", 3),
}
_UNCITED = "已执行检索，本轮没有取得可核对的网页引用"


def _objects(value):
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []


def _text(value):
    return value.strip() if isinstance(value, str) else ""


def _integer(value):
    return value if type(value) is int and value >= 0 else None


def _count(data, *path):
    for field in path:
        data = data.get(field) if isinstance(data, dict) else None
    return _integer(data)


def _position(text, citation):
    start, end = citation.get("start_index"), citation.get("end_index")
    return type(start) is int and type(end) is int and 0 <= start < end <= len(text) and bool(text[start:end].strip())


def _annotations(block, field):
    items = block.get(field)
    if items is None:
        return []
    if not isinstance(items, list) or any(not isinstance(item, dict) for item in items):
        raise ProviderError("服务返回的网页引用格式无效")
    return items


def _response_texts(output):
    texts = []
    for message in output:
        if message.get("type") != "message" or message.get("role") != "assistant":
            continue
        if message.get("status") not in (None, "completed") or not isinstance(message.get("content"), list):
            raise ProviderError("模型公网检索回答未完成")
        for block in _objects(message["content"]):
            if block.get("type") == "refusal":
                raise ProviderError("模型拒绝完成本轮公网核查")
            if block.get("type") == "output_text" and _text(block.get("text")):
                texts.append(block)
    if not texts:
        raise ProviderError("模型未返回最终检索回答")
    return texts


class _Round:
    def __init__(self, label, key, actor_profile=False):
        self.key = key
        self.actor_profile = actor_profile
        self.rows = []
        self.dates = {}
        self.step = dict(label=label, status="ok", searches=0, opened=0, finds=0, citations=0)
        self.confirmed_empty = False

    def url(self, value):
        if self.actor_profile:
            return wire._public_page_url(value, (self.key,))
        url = wire._public_link(value, clean_tracking=True)
        return "" if self.key and self.key in unquote(url) else url

    def add(self, url, title, excerpt="", kind="title", date=None):
        url = self.url(url)
        if url:
            title = _text(title) or urlsplit(url).hostname
            excerpt = _text(excerpt)
            self.rows.append({"url": url, "title": title[:300].replace(self.key, "[已隐藏]"),
                              "excerpt": excerpt[:800].replace(self.key, "[已隐藏]"),
                              "excerpt_kind": kind if excerpt else "title", "published_at": wire._source_date(date)})

    def partial(self, note):
        self.step.update(status="partial", note=note)


def _anthropic(reply, found):
    blocks = _objects(reply.get("content"))
    if reply.get("role") != "assistant" or reply.get("stop_reason") not in ("end_turn", "stop_sequence", "pause_turn", "max_tokens"):
        raise ProviderError("Claude 未返回已完成的检索回答")
    calls = {b["id"] for b in blocks if b.get("type") == "server_tool_use" and b.get("name") == "web_search" and _text(b.get("id"))}
    completed, sources = set(), {}
    had_results = False
    for block in blocks:
        if block.get("type") != "web_search_tool_result" or _text(block.get("tool_use_id")) not in calls:
            continue
        result = block.get("content")
        if not isinstance(result, list):
            continue  # HTTP 200 may contain a web_search_tool_result_error.
        completed.add(block["tool_use_id"])
        had_results |= bool(result)
        for item in _objects(result):
            if item.get("type") == "web_search_result" and (url := found.url(item.get("url"))):
                sources[url] = item
    found.step["searches"] = len(completed)
    if not completed:
        raise ProviderError("Claude 未返回成功执行的网页搜索结果")
    texts = [b for b in blocks if b.get("type") == "text" and _text(b.get("text"))]
    if not texts and reply.get("stop_reason") not in ("pause_turn", "max_tokens"):
        raise ProviderError("Claude 未返回最终回答")
    saw_annotation = False
    for block in texts:
        for citation in _annotations(block, "citations"):
            if citation.get("type") == "web_search_result_location":
                saw_annotation = True
                url = found.url(citation.get("url"))
                if url in sources:
                    found.add(url, citation.get("title") or sources[url].get("title"), citation.get("cited_text"), "highlight")
    if calls != completed or reply.get("stop_reason") in ("pause_turn", "max_tokens"):
        found.partial("Claude 有未完成的搜索或回答，已保留本轮可核对的引用")
    found.confirmed_empty = not had_results and not saw_annotation and bool(texts)


def _mistral(reply, found):
    output = _objects(reply.get("outputs"))
    tools = [b for b in output if b.get("type") == "tool.execution" and b.get("name") == "web_search"]
    completed = {b["id"] for b in tools if _text(b.get("id")) and _text(b.get("completed_at"))}
    found.step["searches"] = len(completed)
    if not completed:
        raise ProviderError("Mistral 未返回已完成的 web_search 执行记录")
    has_final = False
    for message in output:
        if message.get("type") != "message.output" or message.get("role") != "assistant":
            continue
        content = message.get("content")
        has_final |= bool(_text(content))
        previous = ""
        for block in _objects(content):
            if block.get("type") == "text":
                text = _text(block.get("text"))
                has_final |= bool(text)
                previous = text.splitlines()[-1] if text else ""
            elif block.get("type") == "tool_reference" and block.get("tool") == "web_search":
                found.add(block.get("url"), block.get("title"), previous, "summary")
            else:
                previous = ""
    if not has_final:
        raise ProviderError("Mistral 未返回最终回答")
    if any(_text(b.get("id")) not in completed for b in tools):
        found.partial("部分网页搜索没有完成记录")


def _openrouter(reply, found):
    choices = _objects(reply.get("choices"))
    choice = choices[0] if choices else {}
    message = choice.get("message")
    if (choice.get("finish_reason") != "stop" or not isinstance(message, dict) or message.get("role") != "assistant"
            or not _text(message.get("content")) or message.get("refusal")):
        raise ProviderError("OpenRouter 未返回已完成的检索回答")
    usage = reply.get("usage")
    count = _count(usage, "server_tool_use", "web_search_requests")
    if count is None:
        count = _count(usage, "server_tool_use_details", "web_search_requests")
    annotations = _annotations(message, "annotations")
    if count == 0:
        raise ProviderError("OpenRouter 报告本次未执行网页检索")
    for item in annotations:
        citation = item.get("url_citation")
        if item.get("type") != "url_citation" or not isinstance(citation, dict) or not _position(message["content"], citation):
            continue
        found.add(citation.get("url"), citation.get("title"), citation.get("content"), "highlight")
    if count is None:
        found.step["counts_known"] = False
        if not found.rows:
            raise ProviderError("OpenRouter 未返回可核验的网页引用或搜索记录")
    else:
        found.step["searches"] = count


def _perplexity(reply, found):
    if reply.get("status") not in (None, "completed") or reply.get("error"):
        raise ProviderError("Perplexity 公网检索未完成")
    output = _objects(reply.get("output"))
    texts = _response_texts(output)
    batches = [item["results"] for item in output if item.get("type") == "search_results" and isinstance(item.get("results"), list)]
    count = _count(reply, "usage", "tool_calls_details", "search_web", "invocation")
    if count == 0 or (count is None and not batches):
        raise ProviderError("Perplexity 未返回已执行的网页检索记录")
    if count is None:
        found.step["counts_known"] = False
    else:
        found.step["searches"] = count
    if not batches:
        found.partial("Perplexity 已执行网页搜索，本轮没有返回带来源编号的结果")
        return
    # IDs, not positions in search result arrays, identify the sources of [n] citations.
    by_id, dates = {}, {}
    for batch in batches:
        for item in _objects(batch):
            source_id = _integer(item.get("id"))
            if source_id is None or not source_id:
                continue
            if (url := found.url(item.get("url"))) and (stamp := wire._source_date(item.get("date"))):
                dates.setdefault(url, set()).add(stamp)
            if source_id in by_id and found.url((by_id[source_id] or {}).get("url")) != found.url(item.get("url")):
                by_id[source_id] = None  # Contradictory IDs cannot identify one page.
            else:
                by_id.setdefault(source_id, item)
    markers = re.findall(r"\[(\d{1,6})\](?!\()", "\n".join(block["text"] for block in texts))
    for number in dict.fromkeys(markers):
        item = by_id.get(int(number))
        if item:
            url = found.url(item.get("url"))
            found.dates.setdefault(url, set()).update(dates.get(url, ()))
            found.add(url, item.get("title"), item.get("snippet"), "highlight", wire._agreed_date(dates.get(url, ())))
    found.confirmed_empty = not any(batches) and not markers


def _xai(reply, found):
    if reply.get("status") not in (None, "completed") or reply.get("error"):
        raise ProviderError("xAI 公网检索未完成")
    output = _objects(reply.get("output"))
    calls = [item for item in output if item.get("type") == "web_search_call" and item.get("status") == "completed"]
    if not calls or any(not _text(c.get("id")) for c in calls):
        raise ProviderError("xAI 未返回已完成的 web_search 调用")
    actions, incomplete = wire._web_actions(output)
    for field, action_type in (("searches", "search"), ("opened", "open_page"), ("finds", "find_in_page")):
        found.step[field] = sum(a["type"] == action_type for a in actions)
    # Without positional references xAI annotations can enumerate *all* consulted URLs.
    # Retain only real inline annotations. A typed, completed call may omit action details.
    content, saw_citation = [], False
    for block in _response_texts(output):
        inline = []
        for item in _annotations(block, "annotations"):
            if item.get("type") != "url_citation":
                continue
            saw_citation = True
            if _position(block["text"], item):
                title = _text(item.get("title"))
                inline.append(dict(item, title="" if title.isdecimal() else title))
                if not actions:
                    found.add(item.get("url"), inline[-1]["title"])
        content.append(dict(block, annotations=inline))
    if actions and any(b["annotations"] for b in content):
        clean_output = [{"type": "message", "role": "assistant", "content": content}]
        found.rows = wire._openai_citations(dict(reply, output=clean_output), None, found.key, actions=actions, research=True,
                                            actor_profile=found.actor_profile)
        opened = {found.url(a.get("url")) for a in actions if a["type"] == "open_page"}
        for row in found.rows:
            if row["url"] in opened:
                row["inspected"] = True
            row["excerpt"] = re.sub(r"\[\[\d+\]\]\([^\n)]*\)|\[\[\d+\]\]?", "", row["excerpt"]).strip()
            if not row["excerpt"]:
                row["excerpt_kind"] = "title"
    elif actions:
        found.confirmed_empty = not saw_citation and all(a["type"] == "search" and a.get("sources") == [] for a in actions)
    if not actions or len(actions) < len({c["id"] for c in calls}):
        found.step["counts_known"] = False
    if incomplete and any(item.get("status") != "completed" for item in output if item.get("type") == "web_search_call"):
        found.partial("部分网页操作未完成")


_PARSERS = {"anthropic": _anthropic, "mistral": _mistral, "openrouter": _openrouter, "perplexity": _perplexity, "xai": _xai}


def _payload(provider, model, data, prompt, budget, standard):
    tokens = 3072 if standard else 4096
    query = json.dumps(data, ensure_ascii=False)
    if provider == "anthropic":
        return {"model": model, "system": prompt, "messages": [{"role": "user", "content": query}], "max_tokens": tokens,
                "tools": [{"type": "web_search_20250305", "name": "web_search", "max_uses": budget}]}
    if provider == "mistral":
        return {"model": model, "instructions": prompt, "inputs": query, "store": False, "stream": False,
                "tools": [{"type": "web_search"}], "completion_args": {"max_tokens": tokens}}
    if provider == "openrouter":
        # Pin the documented OpenRouter-hosted engine. Auto can silently switch to other providers' grounding tools.
        return {"model": model, "messages": [{"role": "system", "content": prompt}, {"role": "user", "content": query}],
                "max_tokens": tokens, "max_tool_calls": budget, "stream": False,
                "tools": [{"type": "openrouter:web_search", "parameters": {"engine": "exa", "max_results": data["limit"],
                           "max_total_results": data["limit"], "max_characters": 1200}}]}
    result = {"model": model, "instructions": prompt, "input": query, "max_output_tokens": tokens, "stream": False,
              "store": False, "tools": [{"type": "web_search"}]}
    if provider == "perplexity":
        result["instructions"] += " 使用 [1][2] 这样的单编号方括号，逐条引用 search_results 返回的 id。"
        result["max_steps"] = budget + 1
        filters = {}
        for field, bound in (("search_after_date_filter", "published_from_utc"), ("search_before_date_filter", "published_through_utc")):
            if stamp := data.get(bound):
                filters[field] = datetime.fromisoformat(stamp.replace("Z", "+00:00")).astimezone(wire._SHANGHAI).strftime("%m/%d/%Y")
        result["tools"][0].update(max_results=data["limit"], max_tokens=4000 if standard else 6500, max_tokens_per_page=700)
        if filters:
            result["tools"][0]["filters"] = filters
    return result


def search_round(settings, queries, *, start_date, end_date, limit, phase, prior_urls, request_json, date_observations=None,
                 actor_profile=False, single_query=False):
    """Run one explicit provider search, preserving only citations attributable to this response."""
    provider = settings.web_provider
    if not settings.web_enabled or provider not in _ENDPOINTS or not settings.api_key or not settings.model:
        raise ProviderError("请先配置所选厂商的模型和原生检索", 422)
    endpoint = _ENDPOINTS[provider]
    base = urlsplit(settings.endpoint())
    if (base.scheme != "https" or (base.hostname or "").lower().rstrip(".") != urlsplit(endpoint).hostname
            or base.port not in (None, 443) or base.username is not None or base.password is not None or base.query or base.fragment):
        raise ProviderError("此检索仅支持所选厂商的官方 API 地址", 422)
    if phase not in _PHASES or not isinstance(queries, list) or not 1 <= len(queries) <= 4 or any(
            not isinstance(q, str) or not q.strip() or len(q) > 800 or settings.api_key in q for q in queries):
        raise ProviderError("公网检索阶段或公开检索词无效", 422)
    label, instruction, budget = _PHASES[phase]
    if single_query:
        budget = 1
        instruction = "仅核对本次公开检索词所问的事实。优先监管公告、当事方回应、独立佐证，只引用有直接关系的页面。"
    found = _Round(label, settings.api_key, actor_profile)
    start = wire._web_date(start_date, end=False) if start_date else ""
    end = wire._web_date(end_date, end=True) if end_date else ""
    if start and end and start > end:
        raise ProviderError("公网检索起始日期晚于结束日期", 422)
    limit = max(1, min(12, int(limit)))
    data = {"public_queries": list(dict.fromkeys(q.strip() for q in queries)), "limit": limit,
            "published_from_utc": start, "published_through_utc": end}
    if phase == "verify":
        data["prior_public_urls"] = list(dict.fromkeys(url for v in prior_urls or [] if (url := found.url(v))))[:6]
    headers = {"x-api-key": settings.api_key, "anthropic-version": "2023-06-01"} if provider == "anthropic" else {
        "Authorization": "Bearer " + settings.api_key}
    rules = wire._profile_instructions(phase) if actor_profile else wire._RESEARCH_RULES
    payload = _payload(provider, settings.model, data, instruction + rules, budget, phase == "standard")
    try:
        reply = request_json(endpoint, headers, payload, "模型公网检索", timeout=wire._MODEL_TIMEOUT if phase == "standard" else wire._RESEARCH_TIMEOUT)
        _PARSERS[provider](reply, found)
    except ProviderError as exc:
        found.step.update(status="error", note=str(exc))
        if single_query:
            found.step["termination_reason"] = wire._web_error_reason(exc)
        return [], found.step
    found.step["citations"] = len({row["url"] for row in found.rows})
    if not found.rows and found.step["status"] == "ok":
        if found.confirmed_empty:
            found.step["status"] = "empty"
        else:
            found.partial(_UNCITED)
    rows = wire._research_sources(found.rows, limit, actor_profile=actor_profile)
    if date_observations is not None:
        for row in rows:
            date_observations.setdefault(row["url"], set()).update(found.dates.get(row["url"], (row["published_at"],)))
    return rows, found.step
