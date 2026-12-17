"""Private, per-installation model and public search configuration."""
from __future__ import annotations

import base64
from contextlib import closing
from dataclasses import dataclass, field, fields, replace
from ipaddress import ip_address
import json
import os
from pathlib import Path
import re
import sqlite3
from typing import Any
from urllib.parse import SplitResult, urlsplit, urlunsplit

from darkweb_collector.ai_provider_catalog import BY_ID, NATIVE_WEB_PROVIDERS as NATIVE_WEB_PROVIDERS, Service, official_host, resolve_service
from darkweb_collector.runtime import default_db_path, output_root


class ProviderError(RuntimeError):
    def __init__(self, message: str, status_code: int = 502):
        super().__init__(message)
        self.status_code = status_code


ORIGINS = {
    "openai_chat": "https://api.openai.com",
    "openai_responses": "https://api.openai.com",
    "anthropic_messages": "https://api.anthropic.com",
    "gemini": "https://generativelanguage.googleapis.com",
}
_MODEL_OPERATIONS = {"openai_chat": "/chat/completions", "openai_responses": "/responses",
                     "anthropic_messages": "/messages", "gemini": ":generateContent"}
_VERSION_PATH = re.compile(r"/v\d+(?:\.\d+)*(?:(?:alpha|beta)\d*)?$")
_SECRETS = ("api_key", "web_api_key")
_DEEPSEEK_MAX_OUTPUT_TOKENS = 393_216
RESEARCH_LIMITS = {"deep_search_query_limit": (1, 32, "深度检索查询次数"), "deep_search_document_limit": (0, 20, "深度检索原文数")}


def _valid_review_limit(value: object) -> bool:
    return type(value) is int and 1 <= value <= _DEEPSEEK_MAX_OUTPUT_TOKENS


def _origin(url: SplitResult) -> tuple:
    return url.scheme, (url.hostname or "").rstrip("."), url.port or (443 if url.scheme == "https" else 80)


def local_host(host: str) -> bool:
    host = host.rstrip(".").lower()
    try:
        ip = ip_address(host)
    except ValueError:
        return host == "localhost" or host.endswith((".localhost", ".local", ".lan", ".internal")) or "." not in host
    return ip.is_loopback or (ip.is_private and not (ip.is_link_local or ip.is_unspecified or ip.is_reserved or ip.is_multicast))


def _parse_base(value: str) -> SplitResult:
    try:
        parts = urlsplit(value)
        host = parts.hostname or ""
        if (parts.scheme not in {"http", "https"} or not host or parts.username is not None
                or parts.password is not None or parts.query or parts.fragment or any(ch in value for ch in "\\{}<>")
                or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in value)
                or (parts.port is not None and parts.port < 1)):
            raise ValueError
    except (UnicodeError, ValueError):
        raise ProviderError("模型地址须为有效的 HTTP(S) 地址，且不含账号、查询参数或片段", 422) from None
    if parts.scheme == "http" and not local_host(host):
        raise ProviderError("公网模型地址须使用 HTTPS，内网 HTTP 服务可填写本机或内网地址", 422)
    return parts


@dataclass(frozen=True)
class ProviderSettings:
    protocol: str = "openai_chat"
    base_url: str = ""
    model: str = ""
    api_key: str = field(default="", repr=False)
    web_enabled: bool = False
    web_api_key: str = field(default="", repr=False)
    web_provider: str = "exa"  # Existing installations used Exa.
    provider_id: str = ""  # Historic configurations are identified by the service URL.
    deepseek_verify_max_output_tokens: int = 16_384
    deep_search_query_limit: int = 32
    deep_search_document_limit: int = 20

    def service_url(self) -> str:
        if self.base_url:
            return self.base_url
        if self.provider_id:
            service = BY_ID.get(self.provider_id)
            if not service or not service.base_url:
                raise ProviderError("请填写所选服务商的资源地址", 422)
            return service.base_url
        return ORIGINS[self.protocol]

    @property
    def service(self) -> Service:
        if not self.base_url and self.provider_id:
            return BY_ID[self.provider_id]
        return resolve_service(self.service_url(), self.provider_id)

    @property
    def has_model_credentials(self) -> bool:
        if self.api_key:
            return True
        return not self.service.requires_key and official_host(_parse_base(self.service_url()).hostname) is None

    @property
    def catalog_service(self) -> Service:
        service = self.service
        return service if self.protocol in service.protocols else BY_ID["custom"]

    @property
    def model_configured(self) -> bool:
        # On-premises compatible gateways can be explicitly configured without a key.
        return bool(self.model and self.has_model_credentials and (self.service.id != "azure" or self.base_url))

    @property
    def can_list_models(self) -> bool:
        return self.catalog_service.can_discover(self.service_url()) and self.has_model_credentials

    @property
    def is_deepseek(self) -> bool:
        return self.service.id == "deepseek"

    @property
    def supports_deepseek_web(self) -> bool:
        return self.is_deepseek and self.service.supports_web(self.protocol, self.model, self.service_url())

    @property
    def web_configured(self) -> bool:
        if not self.web_enabled:
            return False
        if self.web_provider == "exa":
            return bool(self.web_api_key)
        service = self.service
        return bool(self.model_configured and service.native and self.web_provider == service.native.id
                    and service.can_configure_web(self.protocol, self.model, self.service_url()))

    def public(self) -> dict:
        service = self.service
        native = service.native if self.web_provider != "exa" and self.web_configured else None
        # A previously configured alternative protocol remains editable through the custom preset.
        preset_id = "custom" if self.protocol not in service.protocols else service.id
        return {"provider_id": preset_id, "protocol": self.protocol, "base_url": self.base_url, "model": self.model,
                "web_enabled": self.web_enabled, "web_provider": self.web_provider, "api_key_configured": bool(self.api_key),
                "web_api_key_configured": bool(self.web_api_key),
                "deepseek_verify_max_output_tokens": self.deepseek_verify_max_output_tokens,
                "deepseek_max_output_tokens": _DEEPSEEK_MAX_OUTPUT_TOKENS,
                "deep_search_query_limit": self.deep_search_query_limit, "deep_search_document_limit": self.deep_search_document_limit,
                "deep_web_ready": self.web_configured and self.model_configured,
                "native_web_ready": bool(native), "native_web_label": service.label if native else "",
                "native_web_budget": (f"本轮最多发起 {self.deep_search_query_limit} 次公网查询，另读 {self.deep_search_document_limit} 篇原文。"
                                      "模型和搜索服务按实际用量计费。" if self.web_configured else ""),
                "model_configured": self.model_configured, "web_configured": self.web_configured}

    def endpoint(self) -> str:
        base = _parse_base(self.service_url())
        path = base.path.rstrip("/")
        suffix = _MODEL_OPERATIONS[self.protocol]
        service = self.service
        if service.id == "azure" and "/deployments/" in path:
            raise ProviderError("请使用 Azure 资源的 /openai/v1 地址，并在模型名称中填写部署名", 422)
        if service.id == "perplexity" and self.protocol == "openai_responses" and path == "/v1/agent":
            return urlunsplit(base._replace(path="/v1/responses"))
        if service.id == "qwen" and path == "/api/v1/models":
            path = ""
        if service.id == "cohere" and path == "/v1/models":
            path = ""
        if service.id == "fireworks" and path == "/v1/accounts/fireworks/models":
            path = ""
        if self.protocol == "gemini":
            model = self.model.removeprefix("models/")
            if model and not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9._-]*", model):
                raise ProviderError("Gemini 模型名格式无效", 422)
            if path.endswith(suffix):
                if model and not path.endswith("/models/" + model + suffix):
                    raise ProviderError("Gemini 端点中的模型名与所填模型不一致", 422)
                return urlunsplit(base._replace(path=path))
        if path.endswith(suffix):
            return urlunsplit(base._replace(path=path))
        if any(path.endswith(known) for known in _MODEL_OPERATIONS.values()):
            raise ProviderError("模型端点与所选协议不一致", 422)
        deepseek_api = service.id == "deepseek" and self.protocol in ("openai_chat", "openai_responses")
        if path.endswith("/models") and (self.protocol == "gemini" or _VERSION_PATH.search(path[:-len("/models")]) or
                                         (deepseek_api and path == "/models")):
            path = path[:-len("/models")]
        if not path and service.id == "azure":
            path = "/openai/v1"
        elif not path and service.base_url and self.protocol == service.protocols[0]:
            path = urlsplit(service.base_url).path.rstrip("/")
        if not _VERSION_PATH.search(path) and not (deepseek_api and not path):
            path += "/v1beta" if self.protocol == "gemini" else "/v1"
        if self.protocol == "gemini":
            path += "/models/" + model
        return urlunsplit(base._replace(path=path + suffix))

    def models_endpoint(self) -> str:
        # Derive the collection from the same operation URL used for inference, including proxy prefixes.
        parts = urlsplit(self.endpoint())
        directory = {"qwen": "/api/v1/models", "cohere": "/v1/models", "fireworks": "/v1/accounts/fireworks/models"}.get(self.catalog_service.id)
        if directory:
            return urlunsplit(parts._replace(path=directory))
        if self.protocol == "gemini":
            prefix, separator, _ = parts.path.rpartition("/models/")
            if not separator:
                raise ProviderError("无法从此 Gemini 端点定位模型列表", 422)
        else:
            prefix = parts.path.removesuffix(_MODEL_OPERATIONS[self.protocol])
        return urlunsplit(parts._replace(path=prefix + "/models"))

    def web_search_endpoint(self) -> str:
        if self.protocol == "openai_responses":
            return self.endpoint()
        if self.protocol == "openai_chat":
            return self.endpoint().removesuffix("/chat/completions") + "/responses"
        raise ProviderError("模型自带搜索需要支持 Responses web_search 的 OpenAI 协议服务", 422)


def _db_path() -> Path:
    path = (default_db_path().parent / "ai-assistant" / "credentials" / "providers.db").resolve()
    if path.is_relative_to(output_root().resolve()):
        raise ProviderError("模型凭据目录必须位于公开镜像目录之外", 503)
    return path


def _windows_protect(data: bytes, *, decrypt: bool) -> bytes:
    """Bind persisted Windows keys to the account running the application."""
    import ctypes
    from ctypes import wintypes

    class Blob(ctypes.Structure):
        _fields_ = [("size", wintypes.DWORD), ("data", ctypes.c_void_p)]

    buffer = ctypes.create_string_buffer(data)
    source = Blob(len(data), ctypes.cast(buffer, ctypes.c_void_p))
    destination = Blob()
    api = ctypes.WinDLL("crypt32")
    convert = api.CryptUnprotectData if decrypt else api.CryptProtectData
    convert.argtypes = [ctypes.POINTER(Blob), ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
                        ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(Blob)]
    convert.restype = wintypes.BOOL
    if not convert(ctypes.byref(source), None, None, None, None, 1, ctypes.byref(destination)):
        raise ProviderError("服务账号无法处理已保存的模型凭据", 503)
    try:
        return ctypes.string_at(destination.data, destination.size)
    finally:
        free = ctypes.WinDLL("kernel32").LocalFree
        free.argtypes, free.restype = [ctypes.c_void_p], ctypes.c_void_p
        free(destination.data)


def _store_key(value: str) -> str:
    if not value or os.name != "nt":
        return value
    return "dpapi:" + base64.b64encode(_windows_protect(value.encode(), decrypt=False)).decode("ascii")


def _read_settings(connection: sqlite3.Connection, replace_keys: tuple[str, ...] = (), *, reveal: bool = True) -> ProviderSettings:
    exists = connection.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='provider_settings'").fetchone()
    if not exists:
        return ProviderSettings()
    row = connection.execute("SELECT payload FROM provider_settings WHERE id=1").fetchone()
    if row is None:
        return ProviderSettings()
    try:
        payload = json.loads(row[0])
        for name in _SECRETS:
            value = payload[name]
            if name in replace_keys:
                # Allow credential replacement after restoring data under a different OS account.
                payload[name] = ""
            elif value and not reveal:
                payload[name] = "configured"
            elif value and (os.name == "nt" or value.startswith("dpapi:")):
                if os.name != "nt" or not value.startswith("dpapi:"):
                    raise ValueError
                payload[name] = _windows_protect(base64.b64decode(value[6:], validate=True), decrypt=True).decode()
        settings = ProviderSettings(**payload)
        if (settings.protocol not in ORIGINS or (settings.provider_id and settings.provider_id not in BY_ID)
                or not isinstance(settings.web_enabled, bool)
                or not _valid_review_limit(settings.deepseek_verify_max_output_tokens)
                or any(type(getattr(settings, k)) is not int or not lo <= getattr(settings, k) <= hi
                       for k, (lo, hi, _) in RESEARCH_LIMITS.items())
                or (settings.web_provider != "exa" and settings.web_provider not in NATIVE_WEB_PROVIDERS)
                or any(not isinstance(getattr(settings, key), str) for key in ("provider_id", "base_url", "model", *_SECRETS))):
            raise ValueError
        return settings
    except (KeyError, TypeError, ValueError, UnicodeError, AttributeError):
        raise ProviderError("模型服务配置文件无效", 503) from None


def _load_settings(*, reveal: bool, replace_keys: tuple[str, ...] = ()) -> ProviderSettings:
    path = _db_path()
    if not path.exists():
        return ProviderSettings()
    try:
        with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=5)) as db:
            return _read_settings(db, replace_keys, reveal=reveal)
    except (sqlite3.Error, OSError):
        raise ProviderError("无法读取模型服务配置", 503) from None


def load_settings() -> ProviderSettings:
    return _load_settings(reveal=True)


def describe_settings() -> dict:
    return _load_settings(reveal=False).public()


def _merge_settings(current: ProviderSettings, patch: dict) -> ProviderSettings:
    values = {item.name: getattr(current, item.name) for item in fields(current)}
    if set(patch) - (values.keys() | {"clear_api_key", "clear_web_api_key"}):
        raise ProviderError("模型配置字段无效", 422)
    for name, (minimum, maximum, label) in RESEARCH_LIMITS.items():
        if name in patch:
            value = patch[name]
            if type(value) is not int or not minimum <= value <= maximum:
                raise ProviderError(f"{label}须为 {minimum} 至 {maximum} 的整数", 422)
            values[name] = value
    if "deepseek_verify_max_output_tokens" in patch:
        limit = patch["deepseek_verify_max_output_tokens"]
        if not _valid_review_limit(limit):
            raise ProviderError(f"第二轮复核输出上限须为 1 至 {_DEEPSEEK_MAX_OUTPUT_TOKENS:,} 的整数", 422)
        values["deepseek_verify_max_output_tokens"] = limit
    for name in ("web_enabled", "clear_api_key", "clear_web_api_key"):
        if name in patch and type(patch[name]) is not bool:
            raise ProviderError("模型配置开关须为布尔值", 422)
    for name, limit in (("base_url", 2048), ("model", 256), ("protocol", 40), ("api_key", 4096),
                        ("web_api_key", 4096), ("web_provider", 24), ("provider_id", 32)):
        if name in patch:
            value = patch[name]
            if not isinstance(value, str) or len(value) > limit or any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
                raise ProviderError("模型配置包含无效的文本字段", 422)
            value = value.strip()
            if name in _SECRETS:
                if value and (not value.isascii() or any(ch.isspace() for ch in value)):
                    raise ProviderError("API Key 格式无效", 422)
                if not value:
                    continue
            values[name] = value
    for name in _SECRETS:
        if patch.get("clear_" + name):
            if patch.get(name, "").strip():
                raise ProviderError("不能同时设置和清空同一项 API Key", 422)
            values[name] = ""
    if "web_enabled" in patch:
        values["web_enabled"] = patch["web_enabled"]
    if values["provider_id"] and values["provider_id"] not in BY_ID:
        raise ProviderError("不支持的模型服务商", 422)
    if "provider_id" in patch and values["provider_id"] and values["provider_id"] != current.service.id:
        preset = BY_ID[values["provider_id"]]
        if "base_url" not in patch:
            values["base_url"] = preset.base_url
        if "protocol" not in patch:
            values["protocol"] = preset.protocols[0]
    elif "provider_id" not in patch and "base_url" in patch and values["base_url"] != current.base_url:
        # Old clients only send a URL; do not leave the newly selected origin tied to the previous preset.
        values["provider_id"] = "" if current.provider_id != "local" else "local"
    settings = ProviderSettings(**values)
    if settings.protocol not in ORIGINS:
        raise ProviderError("不支持的模型 API 协议", 422)
    if settings.web_provider != "exa" and settings.web_provider not in NATIVE_WEB_PROVIDERS:
        raise ProviderError("不支持的公网检索方式", 422)
    old_origin = _origin(urlsplit(current.service_url()))
    new_origin = _origin(_parse_base(settings.service_url()))
    service = settings.service
    if settings.provider_id not in ("", "custom") and settings.provider_id != service.id:
        raise ProviderError("服务地址与所选服务商不匹配，请使用对应地址或选择自定义兼容服务", 422)
    if settings.provider_id and settings.provider_id != "custom" and settings.protocol not in service.protocols:
        raise ProviderError("当前服务商不支持所选 API 协议", 422)
    if old_origin != new_origin:
        if current.api_key and settings.api_key and not patch.get("api_key", "").strip():
            raise ProviderError("切换模型服务地址时请填写该服务的 API Key，或清除原 API Key", 422)
        if "model" not in patch:
            settings = replace(settings, model="")
        if (settings.web_provider in NATIVE_WEB_PROVIDERS
                and "web_provider" not in patch and "web_enabled" not in patch):
            settings = replace(settings, web_enabled=False)
    settings.endpoint()
    if settings.web_enabled and settings.web_provider in NATIVE_WEB_PROVIDERS:
        if not service.native or settings.web_provider != service.native.id or not service.can_configure_web(settings.protocol, settings.model, settings.service_url()):
            raise ProviderError(f"{service.label} 的当前协议或模型不支持所选联网方式，请更换模型或公网检索方式", 422)
    return settings


def _replaced_keys(patch: dict) -> tuple[str, ...]:
    return tuple(name for name in _SECRETS if patch.get("clear_" + name) is True or
                 (isinstance(patch.get(name), str) and patch[name].strip()))


def model_list_settings(patch: dict) -> ProviderSettings:
    if not isinstance(patch, dict) or set(patch) - {"provider_id", "protocol", "base_url", "api_key", "clear_api_key"}:
        raise ProviderError("模型列表请求字段无效", 422)
    current = _load_settings(reveal=True, replace_keys=("web_api_key", *_replaced_keys(patch)))
    # A draft host or protocol can be checked before a model is chosen or anything is saved.
    return _merge_settings(current, {**patch, "model": "", "web_enabled": False})


def save_settings(patch: dict[str, Any]) -> ProviderSettings:
    if not isinstance(patch, dict):
        raise ProviderError("模型配置字段无效", 422)
    replace_keys = _replaced_keys(patch)
    # Resolve account-specific capabilities before opening the SQLite writer transaction.
    draft = _merge_settings(_load_settings(reveal=True, replace_keys=replace_keys), patch)
    def checked_service(s):
        if s.web_enabled and s.web_provider != "exa" and s.service.native_catalog_capability and s.model_configured:
            return s.service_url(), s.protocol, s.model, s.api_key
        return None
    checked = checked_service(draft)
    if checked:
        from darkweb_collector.ai_model_catalog import verify_native_capability
        verify_native_capability(draft)
    path = _db_path()
    try:
        path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        fd = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
        os.close(fd)
        with closing(sqlite3.connect(path, timeout=5)) as db, db:
            db.execute("PRAGMA secure_delete=ON")
            db.execute("BEGIN IMMEDIATE")
            settings = _merge_settings(_read_settings(db, replace_keys), patch)
            final_check = checked_service(settings)
            if final_check is not None and final_check != checked:
                raise ProviderError("模型配置已被其他会话修改，请重新读取后保存", 409)
            db.execute("CREATE TABLE IF NOT EXISTS provider_settings(id INTEGER PRIMARY KEY, payload TEXT NOT NULL)")
            payload = {item.name: getattr(settings, item.name) for item in fields(settings)}
            for name in _SECRETS:
                payload[name] = _store_key(payload[name])
            db.execute("INSERT OR REPLACE INTO provider_settings(id, payload) VALUES (1, ?)", (json.dumps(payload),))
        return settings
    except (sqlite3.Error, OSError):
        raise ProviderError("无法保存模型服务配置", 503) from None
