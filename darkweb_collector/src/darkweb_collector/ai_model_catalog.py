"""Read a model service's real text-model directory without crossing its origin."""
from __future__ import annotations

from collections import OrderedDict
from hashlib import sha256
import re
from threading import Lock
from time import monotonic
from urllib.parse import urlencode, urlsplit

from darkweb_collector.ai_provider_catalog import plain_model_issue
from darkweb_collector.ai_provider_settings import ProviderError


_capabilities = OrderedDict()
_cache_lock = Lock()


def _scope(settings):
    return (settings.models_endpoint(), settings.protocol, sha256(settings.api_key.encode()).digest())


def verify_native_capability(settings):
    """An explicit directory flag takes precedence over a documented model fallback."""
    service = settings.service
    if not service.native_catalog_capability:
        return
    with _cache_lock:
        stamp, flags = _capabilities.get(_scope(settings), (0, {}))
        value = flags.get(settings.model) if monotonic() - stamp < 300 else None
    if value is None:
        if service.supports_web(settings.protocol, settings.model, settings.service_url()):
            return
        from darkweb_collector.ai_providers import list_models
        value = list_models(settings).get("native_models", {}).get(settings.model)
    if value is not True:
        raise ProviderError("厂商目录未确认该模型支持联网，请选择支持联网的模型或使用 Exa", 422)


def _usable(item, service):
    kind = item.get("type")
    if service == "together" and kind and kind != "chat":
        return False
    if service == "qianfan" and kind and kind != "chat":
        return False
    endpoints = item.get("endpoints")
    if service == "cohere" and (item.get("is_deprecated") or (isinstance(endpoints, list) and "chat" not in endpoints)):
        return False
    if service == "fireworks" and item.get("supportsServerless") is not True:
        return False
    if service == "hunyuan" and item.get("status") not in (None, "online"):
        return False
    if item.get("active") is False:
        return False
    capabilities = item.get("capabilities")
    if isinstance(capabilities, dict) and capabilities.get("completion_chat") is False:
        return False
    if service == "qwen" and isinstance(capabilities, list) and capabilities and "TG" not in capabilities:
        return False
    modalities = item.get("architecture") or item.get("modalities") or item
    outputs = modalities.get("output_modalities") if isinstance(modalities, dict) else None
    if isinstance(outputs, list) and outputs and "text" not in outputs:
        return False
    return True


def discover(settings, request, headers) -> dict:
    service = settings.catalog_service
    if not service.can_discover(settings.service_url()):
        raise ProviderError(service.model_hint or "请手动填写该服务的模型或部署标识", 422)
    if not settings.can_list_models:
        raise ProviderError("请先填写模型 API 密钥", 422)
    url = settings.models_endpoint()
    name = service.id
    gemini, claude = settings.protocol == "gemini", settings.protocol == "anthropic_messages"
    query = {"pageSize": "200"} if gemini else {"limit": "200"} if claude else {}
    if name == "qwen":
        query = {"page_no": "1", "page_size": "100", "capabilities": "TG"}
    elif name == "cohere":
        query = {"endpoint": "chat", "page_size": "1000"}
    elif name == "siliconflow":
        query = {"type": "text", "sub_type": "chat"}
    elif name == "fireworks":
        query = {"pageSize": "100"}

    pinned = ""
    if gemini and urlsplit(settings.base_url).path.rstrip("/").endswith(":generateContent"):
        pinned = urlsplit(settings.base_url).path.rstrip("/").rsplit("/models/", 1)[-1].removesuffix(":generateContent")
    models, cursors = {}, set()
    flags = {}
    def finish(truncated):
        result = {"models": list(models), "truncated": truncated}
        if service.native_catalog_capability:
            with _cache_lock:
                key = _scope(settings)
                _capabilities[key] = (monotonic(), dict(flags))
                _capabilities.move_to_end(key)
                if len(_capabilities) > 32:
                    _capabilities.popitem(last=False)
            if flags:
                result["native_models"] = flags
        return result
    token, deadline = settings.api_key, monotonic() + 20
    for number in range(1, 11):
        remaining = deadline - monotonic()
        if remaining <= 0:
            if not models:
                raise ProviderError("读取模型列表超时")
            break
        try:
            options = {"allow_array": True} if name == "together" else {}
            page = request(url + ("?" + urlencode(query) if query else ""), headers, None, "模型列表服务", timeout=remaining, **options)
        except ProviderError:
            if models:
                break
            raise
        items = None
        if name == "together" and isinstance(page, list):
            items, page = page, {}
        elif isinstance(page, dict):
            if name == "qwen":
                page = page.get("output")
                items = page.get("models") if isinstance(page, dict) else None
            else:
                items = page.get("models" if gemini or name in ("cohere", "fireworks") else "data")
        if not isinstance(items, list):
            raise ProviderError("服务返回的模型列表格式无效")
        for item in items:
            if not isinstance(item, dict) or not _usable(item, name):
                continue
            field = "name" if gemini or name in ("cohere", "fireworks") else "model" if name == "qwen" else "id"
            model = item.get(field)
            if not isinstance(model, str):
                continue
            model = model.strip()
            if gemini:
                model = model.removeprefix("models/")
                methods = item.get("supportedGenerationMethods")
                if methods is not None and (not isinstance(methods, list) or "generateContent" not in methods):
                    continue
                if (pinned and model != pinned) or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9._-]*", model):
                    continue
            if name != "custom" and re.search(r"(?:^|[-/])(?:embeddings?|rerank(?:er)?|whisper|transcribe|tts|asr|moderation|realtime|dall-e|gpt-image|sora)(?:$|[-/:.])", model, re.I):
                continue
            if plain_model_issue(name, model):
                continue
            if not model or len(model) > 256 or not model.isprintable() or model == token or (len(token) >= 8 and token in model):
                continue
            if model not in models and len(models) >= 1000:
                return finish(True)
            models[model] = None
            if service.native_catalog_capability:
                flag = item
                for part in service.native_catalog_capability.split("."):
                    flag = flag.get(part) if isinstance(flag, dict) else None
                if type(flag) is bool:
                    flags[model] = flag and flags.get(model, True)
        if name == "qwen":
            total = page.get("total")
            if isinstance(total, int) and number * int(query["page_size"]) < total:
                if not items or page.get("page_no", number) != number:
                    break
                query["page_no"] = str(number + 1)
                continue
            if not isinstance(total, int) and len(items) >= int(query["page_size"]):
                break
        if (gemini or name == "fireworks") and page.get("nextPageToken"):
            parameter, cursor = "pageToken", page["nextPageToken"]
        elif claude and page.get("has_more") is True:
            parameter, cursor = "after_id", page.get("last_id")
        elif name == "cohere" and page.get("next_page_token"):
            parameter, cursor = "page_token", page["next_page_token"]
        else:
            return finish(False)
        if (not isinstance(cursor, str) or not cursor or len(cursor) > 2048 or not cursor.isprintable()
                or cursor in cursors or cursor == token or (len(token) >= 8 and token in cursor)):
            break
        cursors.add(cursor)
        query[parameter] = cursor
    return finish(True)
