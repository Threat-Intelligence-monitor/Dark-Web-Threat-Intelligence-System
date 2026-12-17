"""Public-source search using the selected Chinese service's own API and credentials."""
from __future__ import annotations

from datetime import date, datetime
import json
import re
from urllib.parse import unquote, urlsplit

from darkweb_collector import ai_providers as wire
from darkweb_collector.ai_provider_settings import ProviderError


_DIRECT = {"glm": ("/api/paas/v4/web_search", "search_result"),
           "kimi": ("/v1/tools/search_pro", "search_results"),
           "qianfan": ("/v2/ai_search/web_search", "references")}
PROVIDERS = frozenset((*_DIRECT, "qwen", "ark", "hunyuan", "minimax", "mimo"))
_PHASES = {"standard": "公网检索", "discover": "多角度公开检索", "verify": "原文与独立来源复核"}
_MARKER = re.compile(r"\[ref_(\d+)\]")
_UNCITED = "已执行搜索，本轮没有取得可核对的网页引用"


def _text(value):
    return value.strip() if isinstance(value, str) else ""


def _objects(value):
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []


def _count(data, *path):
    for field in path:
        data = data.get(field) if isinstance(data, dict) else None
    return data if type(data) is int and data >= 0 else None


def _publication_date(value):
    stamp = wire._source_date(value)
    # Baidu and MiMo can supply a local clock time without an offset. Keep only the date.
    if not stamp and isinstance(value, str) and re.fullmatch(r"\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?", value):
        try:
            return datetime.fromisoformat(value).date().isoformat()
        except ValueError:
            pass
    return stamp


def _window_date(value):
    if not value:
        return ""
    try:
        return date.fromisoformat(str(value)[:10]).isoformat()
    except ValueError:
        raise ProviderError("公网检索日期无效", 422) from None


def _direct_request(provider, host, queries, links, window, limit, phase, actor_profile=False, single_query=False):
    # Independent search engines take a single keyword string, not instructions or
    # prior page contents. A verification pass adds the original publisher's domain.
    query = " ".join(queries)
    if single_query:
        query = queries[0]
        if links:
            query += " site:" + urlsplit(links[0]).hostname
    elif actor_profile:
        if phase == "verify":
            query = next((q for q in queries if re.search(r"防护|缓解|防御|defen[cs]|mitigat", q, re.I)), queries[-1])
            query += " 公开通报 行为类别 防护建议" if re.search(r"[\u3400-\u9fff]", query) else " public advisory observed behavior mitigation"
        else:
            query = queries[0] + (" 公开组织背景 代表事件" if re.search(r"[\u3400-\u9fff]", queries[0]) else " public profile representative incidents")
    elif phase == "verify":
        domains = dict.fromkeys(urlsplit(link).hostname for link in links)
        query = " ".join([queries[0], "原始公告 独立报道 核实", *domains])
    if provider == "kimi":
        return {"text_query": query, "limit": limit, "timeout_seconds": 30, **({"time_window": window} if window else {})}
    if window:
        query += " " + " 至 ".join(window.values())
    if provider == "glm":
        if host == "api.z.ai":
            return {"search_query": query, "search_engine": "search-prime"}
        return {"search_query": query, "search_engine": "search_std", "search_intent": False, "count": limit}
    return {"messages": [{"role": "user", "content": query}], "search_source": "baidu_search_v2",
            "resource_type_filter": [{"type": "web", "top_k": limit}]}


def _direct_results(provider, reply, actor_profile=False):
    data = reply.get(_DIRECT[provider][1])
    if not isinstance(data, list):
        raise ProviderError("官方搜索接口未返回网页结果列表，请核对搜索权限与额度")
    results = []
    for item in _objects(data):
        if provider == "qianfan" and item.get("type") != "web":
            continue
        chunks = [_text(c.get("text")) for c in _objects(item.get("chunks"))] if provider == "kimi" else []
        excerpts = [chunk for chunk in chunks if chunk][:4 if actor_profile else 1]
        for excerpt in excerpts or [""]:
            results.append((item.get("link") if provider == "glm" else item.get("url"), item.get("title"),
                            excerpt or item.get("snippet") or item.get("content"), "highlight" if excerpt else "search_summary",
                            item.get("publish_date") if provider == "glm" else item.get("date")))
    return results, 1, not data


def _final_message(choices):
    for choice in _objects(choices):
        message = choice.get("message")
        if (choice.get("finish_reason") not in (None, "stop") or not isinstance(message, dict)
                or message.get("role") not in (None, "assistant")):
            continue
        content = message.get("content")
        body = _text(content) or "\n".join(_text(part.get("text")) for part in _objects(content))
        if body.strip():
            return message, body
    raise ProviderError("模型未返回完整的联网检索回答")


def _dashscope_events(body):
    """Merge incremental text and the separately delivered source table before resolving markers."""
    text, sources = [], []
    finish = ""
    saw_table = False
    usage = {}
    for event in re.split(r"\r?\n\r?\n", body.decode("utf-8-sig")):
        fields = event.splitlines()
        if any(line.partition(":")[2].strip() == "error" for line in fields if line.startswith("event:")):
            raise ProviderError("百炼联网搜索流返回错误")
        data = "\n".join(line[5:].lstrip(" ") for line in fields if line.startswith("data:"))
        if not data or data == "[DONE]":
            continue
        try:
            frame = json.loads(data)
        except ValueError:
            raise ProviderError("百炼联网搜索流格式无效") from None
        output = frame.get("output") if isinstance(frame, dict) else None
        if not isinstance(output, dict) or frame.get("code"):
            raise ProviderError("百炼联网搜索流未返回有效结果")
        info = output.get("search_info")
        if isinstance(info, dict) and isinstance(info.get("search_results"), list):
            sources.extend(_objects(info["search_results"]))
            saw_table = True
        if isinstance(frame.get("usage"), dict):
            usage = frame["usage"]
        for choice in _objects(output.get("choices")):
            message = choice.get("message")
            if not isinstance(message, dict) or message.get("role") not in (None, "assistant"):
                continue
            content = message.get("content")
            if isinstance(content, str):
                text.append(content)
            else:
                text.extend(part["text"] for part in _objects(content) if isinstance(part.get("text"), str))
            if choice.get("finish_reason") not in (None, "", "null"):
                finish = choice["finish_reason"]
    if finish != "stop":
        raise ProviderError("百炼联网搜索流未完整结束")
    output = {"choices": [{"finish_reason": finish, "message": {"role": "assistant", "content": "".join(text)}}]}
    if saw_table:
        output["search_info"] = {"search_results": sources}
    return {"output": output, "usage": usage}


def _qwen_results(reply):
    output = reply.get("output")
    if not isinstance(output, dict):
        raise ProviderError("百炼未返回联网结果")
    _, body = _final_message(output.get("choices"))
    info = output.get("search_info")
    sources = info.get("search_results") if isinstance(info, dict) else None
    count = _count(reply, "usage", "plugins", "search", "count")
    if not isinstance(sources, list):
        raise ProviderError("百炼未返回结构化搜索来源，请检查模型与地域")
    cited = {}
    for item in _objects(sources):
        index = str(item.get("index"))
        if index not in cited:
            cited[index] = item
        elif cited[index] and cited[index].get("url") != item.get("url"):
            cited[index] = None
    results = []
    for paragraph in body.splitlines():
        sentence = ""
        end = 0
        for marker in _MARKER.finditer(paragraph):
            preceding = paragraph[end:marker.start()].strip()
            if preceding:
                # Only attach text immediately preceding this marker, preserving repeated citations.
                sentence = re.split(r"(?<=[。！？!?])", preceding.rstrip("。！？!?"))[-1].strip()
            end = marker.end()
            if item := cited.get(marker[1]):
                results.append((item.get("url"), item.get("title"), sentence, "summary", None))
    if count == 0 or count is None and not sources:
        raise ProviderError("百炼未返回已执行的联网搜索")
    # DashScope's count measures search *intents*, including throttled attempts.
    # Even an empty source table with a positive count does not establish zero hits.
    return results, None, False


def _ark_results(reply):
    message, _ = _final_message(reply.get("choices"))
    annotations = message.get("annotations")
    count = _count(reply, "usage", "tool_usage", "web_search")
    results = []
    for annotation in _objects(annotations):
        citation = annotation.get("url_citation")
        if annotation.get("type") == "url_citation" and isinstance(citation, dict):
            results.append((citation.get("url"), citation.get("title"), "", "title", None))
    if count == 0 or count is None and not results:
        raise ProviderError("方舟未返回可核对的联网搜索动作或引用")
    # A positive meter with no annotations proves execution, but not zero search hits.
    return results, count, False


def _mimo_results(reply):
    message, _ = _final_message(reply.get("choices"))
    annotations = message.get("annotations")
    items = [(citation.get("url"), citation.get("title"), citation.get("summary"), "summary", citation.get("publish_time"))
             for citation in _objects(annotations) if citation.get("type") == "url_citation" and _text(citation.get("url"))]
    count = _count(reply, "usage", "web_search_usage", "tool_usage")
    pages = _count(reply, "usage", "web_search_usage", "page_usage")
    if message.get("refusal") or count == 0 or (count is None and not items and not pages):
        raise ProviderError("MiMo 未返回可核对的联网检索，请核对所选模型和控制台的联网服务插件")
    if pages == 0 and items:
        raise ProviderError("MiMo 返回的网页数与来源引用不一致")
    # page_usage counts returned search results; it does not attest to inspecting any page.
    return items, count, pages == 0 and annotations == []


def _responses_results(reply, provider):
    if reply.get("status") not in (None, "completed") or not isinstance(reply.get("output"), list):
        raise ProviderError("联网 Responses 请求未完成")
    output = reply["output"]
    actions, partial = wire._web_actions(output)
    searches = sum(action["type"] == "search" for action in actions)
    if not searches:
        raise ProviderError("未收到已完成的网页搜索记录")
    results = []
    has_text = False
    explicit_empty = True
    for message in _objects(output):
        if message.get("type") != "message" or message.get("role") != "assistant" or message.get("status") not in (None, "completed"):
            continue
        for block in _objects(message.get("content")):
            if block.get("type") != "output_text" or not _text(block.get("text")):
                continue
            has_text = True
            annotations = block.get("annotations")
            explicit_empty &= annotations == []
            for citation in _objects(annotations):
                if citation.get("type") == "url_citation":
                    excerpt = _text(citation.get("content")) if provider == "minimax" else ""
                    results.append((citation.get("url"), citation.get("title"), excerpt, "highlight", None))
    if not has_text:
        raise ProviderError("模型未返回可核对的最终检索回答")
    meter = _count(reply, "usage", "tool_usage", "web_search_call") if provider == "hunyuan" else None
    if meter == 0:
        raise ProviderError("搜索执行记录与用量计数不一致")
    empty = provider == "hunyuan" and explicit_empty and not partial
    return results, meter if meter is not None else searches, empty, partial


def search_round(settings, queries, *, start_date, end_date, limit, phase, prior_urls, request_json, date_observations=None,
                 directory_verified=False, actor_profile=False, single_query=False):
    provider = settings.web_provider
    if provider not in PROVIDERS or phase not in _PHASES:
        raise ProviderError("公网检索服务或阶段无效", 422)
    parts = urlsplit(settings.endpoint())
    service = settings.service
    host = parts.hostname or ""
    supports = service.can_configure_web if directory_verified else service.supports_web
    if not settings.web_enabled or not settings.api_key or service.id != provider or not supports(settings.protocol, settings.model, parts.geturl()):
        raise ProviderError("请在支持该联网功能的官方地域配置模型及其 API Key，并启用对应搜索服务", 422)
    if (not isinstance(queries, list) or not 1 <= len(queries) <= 4 or any(
            not isinstance(q, str) or not q.strip() or len(q) > 800 or re.search(r"https?://|@|[\r\n]|\[已隐藏|\[REDACTED", q, re.I)
            or any(key and key in q for key in (settings.api_key, settings.web_api_key)) for q in queries)):
        raise ProviderError("公网检索仅接受公开主体和主题词", 422)
    queries = list(dict.fromkeys(q.strip() for q in queries))
    links = []
    if phase == "verify":
        for seed in prior_urls or ():
            url = wire._public_link(seed, clean_tracking=True)
            if url and url not in links and not any(key and key in unquote(url) for key in (settings.api_key, settings.web_api_key)):
                links.append(url)
            if len(links) == 4:
                break
    window = {k: _window_date(v) for k, v in (("start", start_date), ("end", end_date)) if v}
    if window.get("start") and window.get("end") and window["start"] > window["end"]:
        raise ProviderError("公网检索起始日期晚于结束日期", 422)
    limit = max(1, min(20, int(limit)))
    headers = {"Authorization": f"Bearer {settings.api_key}"}
    options = {}
    if provider in _DIRECT:
        path = _DIRECT[provider][0]
        payload = _direct_request(provider, host, queries, links, window, limit, phase, actor_profile, single_query)
    else:
        params = {"阶段": _PHASES[phase], "公开主题": queries, "发布时间": window, "结果上限": limit}
        if phase == "verify":
            params["前轮公开链接"] = links
        rules = wire._profile_instructions(phase) if actor_profile else wire._RESEARCH_RULES
        instruction = "只核对本次检索词提出的具体问题，优先公开通报和独立佐证。" if single_query else ""
        prompt = rules + instruction + "按给定阶段检索并逐条注明来源。\n" + json.dumps(params, ensure_ascii=False)
        if provider == "qwen":
            multimodal = settings.model.startswith(("qwen4-", "qwen3.8-", "qwen3.6-", "qwen3.5-",
                                                    "qwen3.7-plus", "qwen3.7-flash"))
            engine = "multimodal-generation" if multimodal else "text-generation"
            path = "/api/v1/services/aigc/" + engine + "/generation"
            message = {"role": "user", "content": [{"text": prompt}] if multimodal else prompt}
            payload = {"model": settings.model, "input": {"messages": [message]}, "parameters": {
                "result_format": "message", "enable_search": True, "search_options": {
                    "forced_search": True, "enable_source": True, "enable_citation": True, "citation_format": "[ref_<number>]"}}}
            if multimodal:
                headers.update({"X-DashScope-SSE": "enable", "Accept": "text/event-stream"})
                payload["parameters"]["incremental_output"] = True
                options["response_decoder"] = _dashscope_events
        elif provider == "ark":
            path = "/api/v3/chat/completions"
            payload = {"model": settings.model, "messages": [{"role": "user", "content": prompt}],
                       "stream": False, "web_search_options": {}}
        elif provider == "mimo":
            path = "/v1/chat/completions"
            headers = {"api-key": settings.api_key}
            payload = {"model": settings.model, "messages": [{"role": "user", "content": prompt}], "stream": False,
                       "thinking": {"type": "disabled"}, "tool_choice": "auto", "tools": [{"type": "web_search",
                       "force_search": True, "max_keyword": 1 if single_query else {"standard": 1, "discover": 2, "verify": 3}[phase], "limit": limit}]}
        else:
            path = "/v1/responses"
            payload = {"model": settings.model, "input": prompt, "tools": [{"type": "web_search"}], "stream": False}
    reply = request_json(parts._replace(path=path, query="", fragment="").geturl(), headers, payload,
                         f"{service.label}公网检索", timeout=wire._MODEL_TIMEOUT if phase == "standard" else wire._RESEARCH_TIMEOUT,
                         **options)
    if not isinstance(reply, dict) or reply.get("error"):
        raise ProviderError("官方搜索服务未返回成功结果")
    partial = False
    if provider in _DIRECT:
        items, count, empty = _direct_results(provider, reply, actor_profile)
    elif provider == "qwen":
        items, count, empty = _qwen_results(reply)
    elif provider == "ark":
        items, count, empty = _ark_results(reply)
    elif provider == "mimo":
        items, count, empty = _mimo_results(reply)
    else:
        items, count, empty, partial = _responses_results(reply, provider)
    rows, observations = [], {}
    for link, title, excerpt, kind, publication in items:
        url = wire._public_page_url(link) if actor_profile else wire._public_link(link, clean_tracking=True)
        if not url or any(key and key in unquote(url) for key in (settings.api_key, settings.web_api_key)):
            continue
        title, excerpt = _text(title) or urlsplit(url).hostname, _text(excerpt)
        for key in (settings.api_key, settings.web_api_key):
            if key:
                title, excerpt = title.replace(key, "[已隐藏]"), excerpt.replace(key, "[已隐藏]")
        observations.setdefault(url, set()).add(_publication_date(publication))
        rows.append({"url": url, "title": title[:300], "excerpt": excerpt[:800], "excerpt_kind": kind if excerpt else "title",
                     "published_at": "", "inspected": False})
    selected = wire._research_sources(rows, limit, actor_profile=actor_profile)
    for row in selected:
        row["published_at"] = wire._agreed_date(observations[row["url"]])
        if date_observations is not None:
            date_observations.setdefault(row["url"], set()).update(observations[row["url"]])
    status = "partial" if partial else "ok" if rows else "empty" if empty else "partial"
    step = dict(label=_PHASES[phase], status=status, searches=count or 0, opened=0, finds=0, citations=len(observations))
    if count is None:
        step["counts_known"] = False
    if status == "partial":
        step["note"] = "部分网页搜索未完成，已保留可核对的引用" if partial else _UNCITED
    return selected, step
