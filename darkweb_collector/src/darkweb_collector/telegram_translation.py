"""On-demand translations of stored, redacted Telegram text."""
from __future__ import annotations

from collections import Counter
from concurrent.futures import Future, ThreadPoolExecutor, TimeoutError as FutureTimeout
from contextlib import suppress
from hashlib import sha256
from http.client import HTTPException as HTTPClientError
import json
import os
from pathlib import Path
import re
from threading import Lock
import time
from urllib.error import HTTPError
from urllib.request import HTTPRedirectHandler, Request, build_opener
import uuid

from darkweb_collector import telegram_account as account
from darkweb_collector import telegram_monitoring as monitoring
from darkweb_collector import telegram_volcengine_translation as volcengine
from darkweb_collector.telegram_collector import _retry_after
from darkweb_collector.vulnerability_i18n import is_translation_error


class TranslationUnavailable(RuntimeError):
    pass


class _IncompleteTranslation(TranslationUnavailable):
    pass


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


PROVIDER = "qwen-mt-flash"
VOLCENGINE = "volcengine"
VOLCENGINE_MONTHLY_CHARACTERS = 2_000_000
TOTAL_TIMEOUT_SECONDS = 60
MAX_CHUNK_CHARACTERS = 1200
MAX_BATCH_LINES = 10
MAX_RESPONSE_BYTES = 256 * 1024
MAX_OUTPUT_CHARACTERS = 80000
_opener = build_opener(_NoRedirect())
_executor = ThreadPoolExecutor(max_workers=2, thread_name_prefix="telegram-translation")
_jobs_lock = Lock()
_jobs: dict[tuple[str, str, str], tuple[Future, float]] = {}
_cooldown: tuple[str, float] = ("", 0.0)
_WORKSPACE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_API_KEY = re.compile(r"[A-Za-z0-9_-]{1,256}")
_SECRET_ACCESS_KEY = re.compile(r"[A-Za-z0-9_+/=-]{1,256}")
_PROTECTED = re.compile(
    r"https?://[^\s<>\"'，。！？；、（）]+|"
    r"(?<![A-Za-z0-9_])CVE-\d{4}-\d{4,12}(?![A-Za-z0-9_])|"
    r"(?<![A-Za-z0-9_])(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?(?:/\d{1,2})?(?![A-Za-z0-9_])|"
    r"(?<![A-Za-z0-9_:])(?:[A-Fa-f0-9]{0,4}:){2,7}[A-Fa-f0-9]{0,4}(?![A-Za-z0-9_:])|"
    r"(?<![A-Za-z0-9_])(?:[A-Fa-f0-9]{128}|[A-Fa-f0-9]{96}|[A-Fa-f0-9]{64}|[A-Fa-f0-9]{40}|[A-Fa-f0-9]{32})(?![A-Za-z0-9_])|"
    r"\[已隐藏[^\]\r\n]{1,40}\]",
    re.IGNORECASE,
)
_MARKER = re.compile(r"ZXQ[0-9A-F]{12}X\d{4}QXZ", re.IGNORECASE)
_ONLINE_PROTECTED = re.compile(
    _PROTECTED.pattern + r"|(?<![A-Za-z0-9_])(?=[A-Za-z0-9_]*\d)[A-Za-z_\d]+(?:[.,:/-]\d[A-Za-z_\d]*)*",
    re.IGNORECASE,
)


def _settings_path() -> Path:
    path = account._paths()[0].with_name("translation.json")
    if path.is_symlink():
        raise account.AccountError(409, "在线翻译配置不能使用文件链接。")
    return path


def _validate_settings(provider: str, workspace_id: str = "", api_key: str = "",
                       access_key_id: str = "", secret_access_key: str = "") -> dict[str, str]:
    if provider == VOLCENGINE:
        access_key_id, secret_access_key = access_key_id.strip(), secret_access_key.strip()
        if not _API_KEY.fullmatch(access_key_id) or not _SECRET_ACCESS_KEY.fullmatch(secret_access_key):
            raise account.AccountError(400, "请输入有效的火山引擎 Access Key ID 和 Secret Access Key。")
        return {"provider": provider, "access_key_id": access_key_id, "secret_access_key": secret_access_key}
    if provider != PROVIDER:
        raise account.AccountError(400, "请选择支持的翻译渠道。")
    workspace_id, api_key = workspace_id.strip().lower(), api_key.strip()
    if not _WORKSPACE.fullmatch(workspace_id):
        raise account.AccountError(400, "请输入百炼北京地域的业务空间 ID。")
    if not _API_KEY.fullmatch(api_key):
        raise account.AccountError(400, "百炼 API Key 格式不正确。")
    return {"provider": provider, "workspace_id": workspace_id, "api_key": api_key}


def _load_settings() -> dict[str, str]:
    path = _settings_path()
    try:
        if path.stat().st_size > 4096:
            raise ValueError("oversize config")
        payload = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(payload, dict):
            raise ValueError("invalid config")
        return _validate_settings(
            payload.get("provider", PROVIDER),
            workspace_id=payload.get("workspace_id", ""),
            api_key=payload.get("api_key", ""),
            access_key_id=payload.get("access_key_id", ""),
            secret_access_key=payload.get("secret_access_key", ""),
        )
    except FileNotFoundError:
        return {}
    except (OSError, ValueError, TypeError, AttributeError, account.AccountError):
        raise account.AccountError(409, "无法读取在线翻译配置，请重新保存。") from None


def _public_config(settings: dict[str, str]) -> dict:
    return {"configured": bool(settings), "provider": settings.get("provider", VOLCENGINE),
            "workspace_id": settings.get("workspace_id", "")}


def translation_config() -> dict:
    return _public_config(_load_settings())


def current_provider() -> str:
    try:
        return _load_settings().get("provider", "")
    except account.AccountError:
        return ""


def save_config(workspace_id: str = "", api_key: str = "", *, provider: str = PROVIDER,
                access_key_id: str = "", secret_access_key: str = "") -> dict:
    settings = _validate_settings(provider, workspace_id, api_key, access_key_id, secret_access_key)
    path = _settings_path()
    temporary = account._prepare_directory() / (".translation-" + uuid.uuid4().hex + ".tmp")
    try:
        with os.fdopen(os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as stream:
            json.dump(settings, stream)
        account._protect(temporary)
        temporary.replace(path)
    except OSError:
        raise account.AccountError(503, "无法保存在线翻译配置。") from None
    finally:
        with suppress(OSError):
            temporary.unlink(missing_ok=True)
    return _public_config(settings)


def _remaining(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TranslationUnavailable("翻译请求超时，请稍后重试")
    return remaining


def _bad_translation(value: object) -> bool:
    if not isinstance(value, str) or not value.strip() or is_translation_error(value):
        return True
    return bool(re.match(
        r"^\s*(?:<\s*(?:!doctype|html|body)\b|"
        r"ERROR\s*(?:403|429|500|502|503)\b|"
        r"TOO MANY REQUESTS\b|RESOURCE_EXHAUSTED\b|SERVICE UNAVAILABLE\b|"
        r"QUOTA EXCEEDED\b|TRANSLATION FAILED\b)", value, re.IGNORECASE,
    ))


def _protect(text: str) -> tuple[str, dict[str, str]]:
    prefix = "ZXQ" + uuid.uuid4().hex[:12].upper()
    replacements: dict[str, str] = {}

    def replace(match) -> str:
        token = f"{prefix}X{len(replacements):04d}QXZ"
        replacements[token] = match.group(0)
        return token

    return _ONLINE_PROTECTED.sub(replace, text), replacements


def _chunks(masked: str) -> list[tuple[str, str, str]]:
    """Keep line separators and whitespace outside independently translated pieces."""
    result = []
    for line in re.split(r"(\r\n|\r|\n)", masked):
        if not line:
            continue
        if not line.strip():
            result.append((line, "", ""))
            continue
        while line:
            end = min(len(line), MAX_CHUNK_CHARACTERS)
            if end < len(line):
                end = max((match.end() for match in re.finditer(r"\s+|[.!?。！？；;]", line[:end])
                           if match.end() >= end // 2), default=end)
                for token in _MARKER.finditer(line):
                    if token.start() < end < token.end():
                        end = token.start() or token.end()
                        break
            piece, line = line[:end], line[end:]
            if not piece.strip():
                result.append((piece, "", ""))
                continue
            prefix = re.match(r"\s*", piece).group(0)
            suffix = re.search(r"\s*$", piece).group(0)
            result.append((prefix, piece[len(prefix):len(piece) - len(suffix)], suffix))
    return result


def _start_cooldown(key: str, retry_after: str | None = None) -> None:
    global _cooldown
    retry_at = time.monotonic() + _retry_after(retry_after or "60")
    with _jobs_lock:
        if _cooldown[0] == key:
            retry_at = max(retry_at, _cooldown[1])
        _cooldown = (key, retry_at)


def _send_request(request: Request, deadline: float, *, label: str, key: str,
                  credentials_help: str, volcengine_characters: int = 0) -> bytearray:
    for attempt in range(2):
        with _jobs_lock:
            if _cooldown[0] == key and time.monotonic() < _cooldown[1]:
                raise TranslationUnavailable(f"{label}已限流，请稍后重试")
        _remaining(deadline)
        if volcengine_characters:
            try:
                permit = monitoring.reserve_volcengine_characters(volcengine_characters, VOLCENGINE_MONTHLY_CHARACTERS)
            except Exception:
                raise TranslationUnavailable("无法核算火山引擎本月用量，请稍后重试") from None
            if not permit:
                raise TranslationUnavailable("本项目本月火山引擎翻译额度已达上限，下月恢复")
        try:
            with _opener.open(request, timeout=min(15, _remaining(deadline))) as response:
                body = bytearray()
                read = getattr(response, "read1", response.read)
                while part := read(min(8192, MAX_RESPONSE_BYTES + 1 - len(body))):
                    body.extend(part)
                    if len(body) > MAX_RESPONSE_BYTES:
                        raise TranslationUnavailable("在线翻译响应超出限制")
                    _remaining(deadline)
            _remaining(deadline)
            return body
        except HTTPError as error:
            code = error.code
            retry_header = error.headers.get("Retry-After") if error.headers else None
            error.close()
            if code == 429:
                _start_cooldown(key, retry_header)
                raise TranslationUnavailable(f"{label}已限流，请稍后重试") from None
            if code in {401, 403, 404}:
                raise TranslationUnavailable(credentials_help) from None
            if code == 402:
                raise TranslationUnavailable(f"{label}额度不足，请检查账户用量") from None
            if code < 500:
                raise TranslationUnavailable(f"{label}未接受本次请求") from None
            if attempt:
                raise TranslationUnavailable(f"{label}暂不可用，请稍后重试") from None
        except (OSError, HTTPClientError):
            if attempt:
                raise TranslationUnavailable(f"{label}连接失败，请稍后重试") from None


def _request_chunk(text: str, language: str, settings: dict[str, str], deadline: float) -> str:
    workspace_id = settings["workspace_id"]
    payload = {
        "model": PROVIDER,
        "messages": [{"role": "user", "content": text}],
        "translation_options": {
            "source_lang": "auto",
            "target_lang": "Chinese" if language == "zh-CN" else "English",
            "domains": "Cybersecurity reporting. Keep line breaks and preserve ZXQ placeholders exactly.",
        },
    }
    request = Request(
        f"https://{workspace_id}.cn-beijing.maas.aliyuncs.com/compatible-mode/v1/chat/completions",
        data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
        headers={"Content-Type": "application/json", "Authorization": "Bearer " + settings["api_key"]},
    )
    body = _send_request(
        request, deadline, label="百炼在线翻译", key=f"{PROVIDER}:{workspace_id}",
        credentials_help="百炼在线翻译无法访问，请检查北京地域的业务空间 ID 和 API Key",
    )
    try:
        choice = json.loads(body)["choices"][0]
        translated = choice["message"]["content"]
        finish_reason = choice["finish_reason"]
    except (IndexError, KeyError, TypeError, ValueError):
        raise TranslationUnavailable("百炼在线翻译返回了无效结果") from None
    if finish_reason == "length":
        raise _IncompleteTranslation("在线译文超出单次输出限制")
    if finish_reason != "stop" or _bad_translation(translated):
        raise TranslationUnavailable("在线翻译未返回完整译文")
    return translated.strip()


def _request_volcengine(lines: list[str], language: str, settings: dict[str, str], deadline: float) -> list[str]:
    request = volcengine.signed_request(lines, language, settings["access_key_id"], settings["secret_access_key"])
    credentials_help = "火山引擎翻译无法访问，请确认已开通机器翻译并检查 AK 和 SK 的权限"
    body = _send_request(request, deadline, label="火山引擎翻译", key=VOLCENGINE,
                         credentials_help=credentials_help, volcengine_characters=sum(map(len, lines)))
    try:
        payload = json.loads(body)
        error = payload.get("ResponseMetadata", {}).get("Error")
        if error:
            code = str(error.get("Code") or error.get("CodeN") or "") if isinstance(error, dict) else ""
            if code == "-429" or code.startswith(("Throttling", "TooManyRequests")):
                _start_cooldown(VOLCENGINE)
                raise TranslationUnavailable("火山引擎翻译已限流，请稍后重试")
            raise TranslationUnavailable({
                "-400": "火山引擎未接受本次翻译请求",
                "-415": "火山引擎不支持本次翻译的语种",
                "-500": "火山引擎翻译暂不可用，请稍后重试",
            }.get(code, credentials_help))
        items = payload["TranslationList"]
        if not isinstance(items, list):
            raise ValueError("invalid translation list")
        return [item["Translation"] for item in items]
    except (AttributeError, KeyError, TypeError, ValueError):
        raise TranslationUnavailable("火山引擎翻译返回了无效结果") from None


def _valid_result(text: object, original: str) -> bool:
    if _bad_translation(text) or len(text) > MAX_OUTPUT_CHARACTERS:
        return False
    protected = Counter(match.group(0) for match in _PROTECTED.finditer(original))
    actual = Counter(match.group(0) for match in _PROTECTED.finditer(text))
    return not (protected - actual) and all(item.startswith("[已隐藏") for item in actual - protected)


def _restore(raw: str, original: str, replacements: dict[str, str]) -> str:
    if Counter(token.upper() for token in _MARKER.findall(raw)) != Counter(replacements.keys()):
        raise TranslationUnavailable("译文未完整保留原文指标")
    # Redact generated text before restoring the values from the stored source.
    translated = "".join(
        replacements[part.upper()] if part.upper() in replacements else monitoring.redact_text(part, MAX_OUTPUT_CHARACTERS)
        for part in re.split(f"({_MARKER.pattern})", raw, flags=re.IGNORECASE)
    )
    if not _valid_result(translated, original):
        raise TranslationUnavailable("翻译服务未返回可验证的完整正文")
    return translated


def _join_pieces(pieces: list[tuple[str, str, str]], values: list[str]) -> str:
    return "".join(before + value + after for (before, _, after), value in zip(pieces, values, strict=True))


def _translate_lines(lines: list[str], language: str, settings: dict[str, str], deadline: float) -> list[str]:
    try:
        if settings.get("provider") == VOLCENGINE:
            values = _request_volcengine(lines, language, settings, deadline)
        else:
            values = _request_chunk("\n".join(lines), language, settings, deadline).splitlines()
        if len(values) != len(lines) or any(
            _bad_translation(value) or "\n" in value.strip() or "\r" in value.strip()
            or Counter(_MARKER.findall(value.upper())) != Counter(_MARKER.findall(line.upper()))
            for line, value in zip(lines, values)
        ):
            raise _IncompleteTranslation("在线译文未保留原文行数或指标")
        return [value.strip() for value in values]
    except _IncompleteTranslation:
        if len(lines) > 1:
            midpoint = len(lines) // 2
            return (_translate_lines(lines[:midpoint], language, settings, deadline)
                    + _translate_lines(lines[midpoint:], language, settings, deadline))
        if not _MARKER.search(lines[0]):
            raise
        # Send the text around any lost placeholders separately.
        pieces = []
        for part in re.split(f"({_MARKER.pattern})", lines[0], flags=re.IGNORECASE):
            pieces.extend([(part, "", "")] if _MARKER.fullmatch(part) else _chunks(part))
        return [_join_pieces(pieces, _translate_pieces(pieces, language, settings, deadline))]


def _translate_pieces(pieces: list[tuple[str, str, str]], language: str,
                      settings: dict[str, str], deadline: float) -> list[str]:
    unique = dict.fromkeys(core for _, core, _ in pieces if any(char.isalpha() for char in _MARKER.sub("", core)))
    translated = {}
    batch, size = [], 0
    for core in unique:
        if batch and (len(batch) >= MAX_BATCH_LINES or size + len(core) > MAX_CHUNK_CHARACTERS):
            translated.update(zip(batch, _translate_lines(batch, language, settings, deadline), strict=True))
            batch, size = [], 0
        batch.append(core)
        size += len(core) + 1
    if batch:
        translated.update(zip(batch, _translate_lines(batch, language, settings, deadline), strict=True))
    return [translated.get(core, core) for _, core, _ in pieces]


def _translate_text(text: str, language: str, settings: dict[str, str], deadline: float) -> dict:
    _remaining(deadline)
    masked, replacements = _protect(text)
    if len(masked) > MAX_OUTPUT_CHARACTERS:
        raise TranslationUnavailable("待翻译文字超过长度限制")
    pieces = _chunks(masked)
    values = _translate_pieces(pieces, language, settings, deadline)
    result = _restore(_join_pieces(pieces, values), text, replacements)
    _remaining(deadline)
    return {"text": result, "source_language": "", "provider": settings.get("provider", PROVIDER)}


def _shared_job(text: str, language: str, settings: dict[str, str]) -> Future:
    settings_fingerprint = sha256(json.dumps(settings, sort_keys=True).encode("utf-8")).hexdigest()
    key = (sha256(text.encode("utf-8")).hexdigest(), language, settings_fingerprint)
    now = time.monotonic()
    with _jobs_lock:
        for old_key, (old_job, created) in list(_jobs.items()):
            if old_job.done() and now - created > TOTAL_TIMEOUT_SECONDS:
                _jobs.pop(old_key, None)
        if key in _jobs:
            existing = _jobs[key][0]
            if not existing.done() or (not existing.cancelled() and existing.exception() is None):
                return existing
            _jobs.pop(key, None)
        if len(_jobs) >= 128:
            for old_key, (old_job, _) in list(_jobs.items()):
                if old_job.done():
                    _jobs.pop(old_key, None)
                    break
        if len(_jobs) >= 128:
            raise TranslationUnavailable("翻译任务较多，请稍后重试")
        future = _executor.submit(_translate_text, text, language, settings, now + TOTAL_TIMEOUT_SECONDS)
        _jobs[key] = (future, now)

    def forget_failure(completed):
        if completed.cancelled() or completed.exception() is not None:
            with _jobs_lock:
                if _jobs.get(key, (None,))[0] is completed:
                    _jobs.pop(key, None)

    future.add_done_callback(forget_failure)
    return future


def translate_message(message_id: str, target_language: str, content_version: str,
                      *, scope: str = "message") -> dict:
    if scope not in {"message", "ocr"}:
        raise ValueError("不支持的翻译内容类型")
    if target_language not in {"original", "zh-CN", "en"}:
        raise ValueError("不支持的翻译目标语言")
    if not re.fullmatch(r"[0-9a-f]{64}", content_version):
        raise ValueError("消息内容版本无效")
    message = monitoring.get_message(message_id)
    if message is None:
        raise monitoring.NotFoundError("消息不存在")
    selected = message["ocr"] if scope == "ocr" else message
    if selected["content_version"] != content_version or (scope == "ocr" and selected["status"] != "done"):
        raise monitoring.ScanBusyError("消息内容已变更，请刷新后重新翻译")
    original = selected["text"]
    base = {"message_id": message_id, "content_version": content_version, "language": target_language, "scope": scope}
    if target_language == "original":
        return {**base, "text": original, "translated": False, "cache_hit": False, "source_language": "", "provider": "original"}
    if not original.strip():
        raise TranslationUnavailable("该消息没有可翻译的文字正文")
    original = monitoring.redact_text(original, MAX_OUTPUT_CHARACTERS + 1)
    if len(original) > MAX_OUTPUT_CHARACTERS:
        raise TranslationUnavailable("待翻译文字超过长度限制")
    cache_language = f"ocr:{target_language}" if scope == "ocr" else target_language
    cached = monitoring.get_translation_cache(message_id, content_version, cache_language)
    valid_cache = cached is not None and _valid_result(cached["text"], original)
    try:
        settings = _load_settings()
    except account.AccountError as error:
        raise TranslationUnavailable(str(error)) from None
    if valid_cache and (not settings or cached["provider"] == settings.get("provider", PROVIDER)):
        return {**base, "text": cached["text"], "translated": True, "cache_hit": True,
                "source_language": cached["source_language"], "provider": cached["provider"]}
    if not settings:
        raise TranslationUnavailable("请在 Telegram 接入的连接配置中设置在线翻译")
    future = _shared_job(original, target_language, settings)
    try:
        result = future.result(timeout=TOTAL_TIMEOUT_SECONDS)
    except FutureTimeout:
        future.cancel()
        raise TranslationUnavailable("翻译请求超时，请稍后重试") from None
    monitoring.save_translation_cache(message_id, content_version, cache_language, result["text"],
                                     result["source_language"], result["provider"])
    return {**base, **result, "translated": True, "cache_hit": False}
