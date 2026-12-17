from __future__ import annotations

import asyncio
from dataclasses import dataclass
from datetime import datetime, timezone
import importlib.util
import json
import logging
import os
from pathlib import Path
import re
import subprocess
import time
from typing import Any
from uuid import uuid4

from darkweb_collector import telegram_collector as collector
from darkweb_collector import telegram_monitoring as monitoring
from darkweb_collector.runtime import output_root


LOGIN_SECONDS = 300
REQUEST_SECONDS = 20
CODE_INTERVAL_SECONDS = 60
DIALOG_LIMIT = 500
_ENVIRONMENT_KEYS = ("TELEGRAM_API_ID", "TELEGRAM_API_HASH", "TELEGRAM_SESSION_PATH", "TELEGRAM_PROXY_URL")
_state_lock = asyncio.Lock()
_pending = None
_code_available_at = 0.0
_auth_logger = logging.getLogger(__name__ + ".client")
_auth_logger.addHandler(logging.NullHandler())
_auth_logger.propagate = False
_auth_logger.setLevel(logging.CRITICAL)


class AccountError(RuntimeError):
    def __init__(self, code: int, message: str, retry_after: int = 0):
        super().__init__(message)
        self.code = code
        self.retry_after = retry_after


@dataclass
class _Login:
    owner: str
    client: Any
    guard: Any
    temporary: Path
    config: dict
    phone: str
    phone_code_hash: str
    expires_at: float
    stage: str = "code"
    tries: int = 0
    timeout_task: Any = None


def _dependency_available() -> bool:
    return importlib.util.find_spec("telethon") is not None


def _managed_externally() -> bool:
    return any(os.environ.get(key, "").strip() for key in _ENVIRONMENT_KEYS)


def _paths() -> tuple[Path, Path]:
    config, default_session = collector.account_paths()
    directory = config.parent
    if directory.absolute() != directory.resolve() or config.is_symlink():
        raise AccountError(409, "Telegram 凭据目录不能使用目录链接或文件链接。")
    if any((parent / ".git").exists() for parent in config.parents):
        raise AccountError(409, "Telegram 凭据必须位于 Git 工作区之外，请调整服务端数据目录。")
    if directory.resolve().is_relative_to(output_root().resolve()):
        raise AccountError(409, "Telegram 私有凭据不能位于对外输出目录内，请调整服务端输出目录。")
    return config, default_session


def _raw_config() -> dict:
    path, _ = _paths()
    if not path.exists():
        return {}
    try:
        if path.stat().st_size > 32768:
            raise ValueError("oversize")
        value = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(value, dict):
            raise ValueError("invalid")
        return value
    except (OSError, ValueError, TypeError):
        raise AccountError(409, "Telegram 已存配置不可读取，请检查服务端配置文件。") from None


def _config() -> dict:
    _paths()
    try:
        value = collector.load_account_config()
    except collector.CollectionError:
        raise AccountError(400, "请先保存有效的 Telegram API ID 和 API Hash。") from None
    if not _managed_externally():
        _session_path(value["session_path"])
    return value


def _session_path(path: Path) -> Path:
    directory = _paths()[0].parent
    if not path.is_absolute() or path.is_symlink() or path.resolve().parent != directory.resolve():
        raise AccountError(409, "网页连接配置仅管理专用 Telegram 凭据目录内的会话。")
    return path


def _protect(path: Path) -> None:
    if os.name != "nt":
        path.chmod(0o700 if path.is_dir() else 0o600)
        return
    command = """
$ErrorActionPreference = 'Stop'
$target = $env:DWTI_TELEGRAM_SECRET_TARGET
$sid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
$system = [System.Security.Principal.SecurityIdentifier]::new('S-1-5-18')
if ([System.IO.Directory]::Exists($target)) {
    $acl = [System.Security.AccessControl.DirectorySecurity]::new()
    foreach ($identity in @($sid, $system)) {
        $rule = [System.Security.AccessControl.FileSystemAccessRule]::new($identity, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
        $acl.AddAccessRule($rule)
    }
} else {
    $acl = [System.Security.AccessControl.FileSecurity]::new()
    foreach ($identity in @($sid, $system)) {
        $rule = [System.Security.AccessControl.FileSystemAccessRule]::new($identity, 'FullControl', 'Allow')
        $acl.AddAccessRule($rule)
    }
}
$acl.SetAccessRuleProtection($true, $false)
if ([System.IO.Directory]::Exists($target)) { [System.IO.Directory]::SetAccessControl($target, $acl) }
else { [System.IO.File]::SetAccessControl($target, $acl) }
"""
    try:
        result = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command],
                                env={**os.environ, "DWTI_TELEGRAM_SECRET_TARGET": str(path)},
                                capture_output=True, timeout=15, creationflags=subprocess.CREATE_NO_WINDOW)
        if result.returncode:
            raise OSError("permission update failed")
    except (OSError, subprocess.SubprocessError):
        raise AccountError(503, "无法设置 Telegram 私有目录权限，配置未启用。") from None


def _prepare_directory() -> Path:
    directory = _paths()[0].parent
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    _protect(directory)
    return directory


def _guard(session: Path):
    lock_path = Path(str(session) + ".lock")
    _session_path(lock_path)
    return collector.file_lock(lock_path)


def _remember(authorization: str, config: dict | None = None) -> None:
    collector._account_authorization = "unauthorized" if authorization == "not_authorized" else authorization
    collector._account_verified_at = datetime.now(timezone.utc).isoformat()
    collector._account_verified_config = ((config["api_id"], config["api_hash"], str(config["session_path"]))
                                          if config else None)


def _public(owner: str, *, status: str = "") -> dict:
    _paths()
    value = {}
    try:
        value = collector.load_account_config()
    except collector.CollectionError:
        pass
    present = bool(value and value["session_path"].is_file())
    authorization = "unknown" if present else "not_authorized"
    fingerprint = ((value["api_id"], value["api_hash"], str(value["session_path"])) if value else None)
    if fingerprint and fingerprint == collector._account_verified_config:
        if collector._account_authorization in {"authorized", "unauthorized", "not_authorized"}:
            authorization = "authorized" if collector._account_authorization == "authorized" else "not_authorized"
    pending = _pending if _pending and _pending.owner == owner else None
    return {"configured": bool(value), "api_id": value.get("api_id"),
            "api_hash_saved": bool(value.get("api_hash")), "proxy_saved": bool(value.get("proxy_url")),
            "session_present": present, "dependency_available": _dependency_available(),
            "authorization": authorization, "managed_externally": _managed_externally(),
            "pending_stage": pending.stage if pending else "none", "login_busy": _pending is not None,
            "masked_phone": ("+" + "*" * max(0, len(pending.phone) - 5) + pending.phone[-4:]) if pending else "",
            "expires_in_seconds": max(0, int(pending.expires_at - time.monotonic())) if pending else 0,
            "status": status or authorization}


def _client(config: dict, session: Path):
    try:
        from telethon import TelegramClient
    except ImportError:
        raise AccountError(503, "账号模式需要安装 darkweb_collector/requirements-telegram.txt 中的依赖。") from None
    return TelegramClient(str(session), config["api_id"], config["api_hash"], proxy=config["proxy"],
                          timeout=12, request_retries=1, connection_retries=1, retry_delay=1,
                          auto_reconnect=False, flood_sleep_threshold=0, receive_updates=False,
                          base_logger=_auth_logger)


async def _disconnect(client) -> None:
    if client is not None:
        try:
            await asyncio.wait_for(client.disconnect(), timeout=5)
        except Exception:
            pass


def _remove_files(path: Path) -> None:
    for suffix in ("", "-journal", "-wal", "-shm"):
        candidate = _session_path(Path(str(path) + suffix))
        if candidate.is_file():
            candidate.unlink()


async def _discard() -> None:
    global _pending
    pending, _pending = _pending, None
    if not pending:
        return
    if pending.timeout_task and pending.timeout_task is not asyncio.current_task():
        pending.timeout_task.cancel()
    try:
        await _disconnect(pending.client)
        _remove_files(pending.temporary)
    finally:
        pending.guard.__exit__(None, None, None)


async def _expire(pending: _Login) -> None:
    await asyncio.sleep(max(0, pending.expires_at - time.monotonic()))
    async with _state_lock:
        if _pending is pending:
            await _discard()


async def _expire_if_due() -> None:
    if _pending and _pending.expires_at <= time.monotonic():
        await _discard()


def _failure(error: Exception) -> AccountError:
    global _code_available_at
    name = type(error).__name__
    if name in {"FloodWaitError", "FloodPremiumWaitError"}:
        seconds = max(30, min(86400, int(getattr(error, "seconds", 900))))
        _code_available_at = max(_code_available_at, time.monotonic() + seconds)
        return AccountError(429, "Telegram 暂时限流，请按提示等待后再试。", seconds)
    if name in {"PhoneCodeInvalidError", "PhoneCodeEmptyError"}:
        return AccountError(400, "验证码不正确，请重新输入。")
    if name == "PasswordHashInvalidError":
        return AccountError(400, "两步验证密码不正确，请重新输入。")
    if name == "PhoneCodeExpiredError":
        return AccountError(400, "验证码已过期，请重新发送验证码。")
    if name in {"PhoneNumberInvalidError", "PhoneNumberBannedError", "ApiIdInvalidError", "ApiIdPublishedFloodError"}:
        return AccountError(400, "手机号或 API 凭据不可用，请检查填写内容。")
    if isinstance(error, (TimeoutError, asyncio.TimeoutError)):
        return AccountError(504, "Telegram 连接超时，请检查网络或代理后重试。")
    if isinstance(error, ImportError):
        return AccountError(503, "Telegram 账号或代理依赖缺失，请安装可选依赖。")
    if isinstance(error, collector.CollectionError):
        return AccountError(409, "Telegram 会话正在被采集或本地登录占用，请稍后重试。")
    if isinstance(error, AccountError):
        return error
    return AccountError(502, "Telegram 操作未完成，请检查凭据、网络及账号状态。")


async def status(owner: str) -> dict:
    async with _state_lock:
        await _expire_if_due()
        return _public(owner)


async def save(owner: str, api_id: int, api_hash: str = "", proxy_url: str = "", clear_proxy: bool = False) -> dict:
    async with _state_lock:
        await _expire_if_due()
        if _managed_externally():
            raise AccountError(409, "当前连接由服务器环境变量管理，请在服务器调整。")
        if _pending:
            raise AccountError(409, "请先完成或取消当前账号授权，再修改连接配置。")
        old = _raw_config()
        api_hash = api_hash.strip() or str(old.get("api_hash") or "")
        proxy_url = "" if clear_proxy else proxy_url.strip() or str(old.get("proxy_url") or "")
        if not isinstance(api_id, int) or isinstance(api_id, bool) or not 0 < api_id < 2**31 or not re.fullmatch(r"[0-9a-fA-F]{32}", api_hash):
            raise AccountError(400, "API ID 或 API Hash 格式不正确。")
        try:
            if len(proxy_url) > 2048 or any(ord(char) < 32 for char in proxy_url):
                raise ValueError("invalid")
            collector.parse_proxy(proxy_url)
        except (ValueError, TypeError):
            raise AccountError(400, "代理格式不正确，请使用 http、socks4 或 socks5 地址。") from None
        config_path, default_session = _paths()
        session = _session_path(Path(str(old.get("session_path") or default_session)))
        if session.exists() and (str(old.get("api_id")) != str(api_id) or old.get("api_hash") != api_hash):
            raise AccountError(409, "已有 Telegram 会话；更换 API 凭据前请先显式断开账号。")
        _prepare_directory()
        temporary = config_path.parent / (".account-" + uuid4().hex + ".tmp")
        try:
            with _guard(session):
                payload = {"api_id": api_id, "api_hash": api_hash, "proxy_url": proxy_url, "session_path": str(session)}
                with os.fdopen(os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as stream:
                    json.dump(payload, stream, ensure_ascii=False)
                _protect(temporary)
                temporary.replace(config_path)
                _remember("unknown")
        except AccountError:
            raise
        except Exception as error:
            raise _failure(error) from None
        finally:
            if temporary.is_file():
                temporary.unlink()
        return _public(owner, status="saved")


async def send_code(owner: str, phone_number: str) -> dict:
    global _pending, _code_available_at
    phone = re.sub(r"[\s()\-]", "", phone_number)
    if not re.fullmatch(r"\+[1-9][0-9]{6,14}", phone):
        raise AccountError(400, "请填写包含国际区号的手机号，例如以 + 开头。")
    async with _state_lock:
        await _expire_if_due()
        if _pending:
            raise AccountError(409, "已有账号授权正在进行，请先完成或取消。")
        if time.monotonic() < _code_available_at:
            raise AccountError(429, "请等待后再发送验证码。", max(1, int(_code_available_at - time.monotonic())))
        config = _config()
        if not _dependency_available():
            raise AccountError(503, "账号模式需要安装 darkweb_collector/requirements-telegram.txt 中的依赖。")
        if config["session_path"].exists():
            raise AccountError(409, "已有 Telegram 会话，请先测试连接，或断开账号后重新授权。")
        directory = _prepare_directory()
        guard = _guard(config["session_path"])
        temporary = directory / (".login-" + uuid4().hex + ".session")
        client = None
        acquired = False
        try:
            guard.__enter__()
            acquired = True
            with os.fdopen(os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb"):
                pass
            _protect(temporary)
            client = _client(config, temporary)
            async with asyncio.timeout(REQUEST_SECONDS):
                await client.connect()
                _code_available_at = time.monotonic() + CODE_INTERVAL_SECONDS
                sent = await client.send_code_request(phone)
            code_hash = str(getattr(sent, "phone_code_hash", "") or "")
            if not code_hash:
                raise AccountError(502, "Telegram 没有返回可用验证码会话，请稍后重试。")
            _pending = _Login(owner, client, guard, temporary, config, phone, code_hash,
                              time.monotonic() + LOGIN_SECONDS)
            _pending.timeout_task = asyncio.create_task(_expire(_pending))
            return _public(owner, status="code_sent")
        except BaseException as error:
            if _pending and _pending.client is client:
                _pending.timeout_task.cancel()
                _pending = None
            await _disconnect(client)
            try:
                _remove_files(temporary)
            finally:
                if acquired:
                    guard.__exit__(None, None, None)
            if not isinstance(error, Exception):
                raise
            raise _failure(error) from None


async def verify(owner: str, code: str = "", password: str = "") -> dict:
    global _pending
    async with _state_lock:
        await _expire_if_due()
        pending = _pending
        if not pending or pending.owner != owner:
            raise AccountError(409, "没有当前账号发起的有效授权流程，请重新发送验证码。")
        if pending.stage == "code" and not re.fullmatch(r"[0-9]{3,10}", code.strip()):
            raise AccountError(400, "请填写有效的数字验证码。")
        if pending.stage == "password" and not password:
            raise AccountError(400, "请填写 Telegram 两步验证密码。")
        pending.tries += 1
        try:
            async with asyncio.timeout(REQUEST_SECONDS):
                if pending.stage == "password":
                    await pending.client.sign_in(password=password)
                else:
                    await pending.client.sign_in(phone=pending.phone, code=code.strip(), phone_code_hash=pending.phone_code_hash)
                if not await pending.client.is_user_authorized():
                    raise AccountError(502, "账号授权未完成，请重新尝试。")
            # Telethon saves its SQLite session during disconnect. Close it once before moving the file.
            await asyncio.wait_for(pending.client.disconnect(), timeout=5)
            pending.client = None
            _protect(pending.temporary)
            target = _session_path(pending.config["session_path"])
            if target.exists():
                raise AccountError(409, "会话状态已变化，请取消后重新检查连接。")
            pending.temporary.replace(target)
            _remember("authorized", pending.config)
            await _discard()
            return _public(owner, status="authorized")
        except asyncio.CancelledError:
            await _discard()
            raise
        except Exception as error:
            name = type(error).__name__
            if name == "SessionPasswordNeededError":
                pending.stage = "password"
                pending.tries = 0
                return _public(owner, status="password_required")
            failure = _failure(error)
            retryable = name in {"PhoneCodeInvalidError", "PhoneCodeEmptyError", "PasswordHashInvalidError"}
            if not retryable or pending.tries >= 5:
                await _discard()
            raise failure from None


async def cancel(owner: str) -> dict:
    async with _state_lock:
        if _pending and _pending.owner != owner:
            raise AccountError(409, "其他管理员正在进行账号授权，请稍后重试。")
        await _discard()
        return _public(owner, status="cancelled")


async def test(owner: str) -> dict:
    async with _state_lock:
        await _expire_if_due()
        if _pending:
            raise AccountError(409, "请先完成或取消当前授权，再测试连接。")
        config = _config()
        if not config["session_path"].is_file():
            raise AccountError(409, "尚未保存账号会话，请先发送验证码并完成授权。")
        _prepare_directory()
        client = None
        try:
            with _guard(config["session_path"]):
                try:
                    client = _client(config, config["session_path"])
                    async with asyncio.timeout(REQUEST_SECONDS):
                        await client.connect()
                        authorized = await client.is_user_authorized()
                    _remember("authorized" if authorized else "not_authorized", config)
                finally:
                    await _disconnect(client)
        except Exception as error:
            raise _failure(error) from None
        return _public(owner)


async def list_public_sources() -> dict:
    async with _state_lock:
        await _expire_if_due()
        if _pending:
            raise AccountError(409, "请先完成或取消当前授权，再读取频道列表。")
        config = _config()
        session = config["session_path"]
        if not session.is_file():
            raise AccountError(409, "请先在连接配置中完成 Telegram 账号授权。")

        entries = {}
        inspected = 0
        client = None
        try:
            from telethon.tl.types import Channel

            if _managed_externally():
                guard = collector.file_lock(Path(str(session) + ".lock"))
            else:
                guard = _guard(session)
            with guard:
                try:
                    client = _client(config, session)
                    client.session.save_entities = False
                    async with asyncio.timeout(REQUEST_SECONDS):
                        await client.connect()
                        authorized = await client.is_user_authorized()
                        _remember("authorized" if authorized else "not_authorized", config)
                        if not authorized:
                            raise AccountError(409, "Telegram 会话已失效，请在连接配置中重新授权。")

                        async for dialog in client.iter_dialogs(limit=DIALOG_LIMIT + 1, ignore_migrated=True):
                            inspected += 1
                            if inspected > DIALOG_LIMIT:
                                break
                            entity = dialog.entity
                            if not isinstance(entity, Channel) or entity.left or not (entity.broadcast or entity.megagroup):
                                continue
                            names = [entity.username]
                            names.extend(alias.username for alias in entity.usernames or [] if alias.active)
                            for name in names:
                                try:
                                    username = monitoring.normalize_source_username(name)
                                except ValueError:
                                    continue
                                entries.setdefault(username, {
                                    "username": username,
                                    "title": monitoring.redact_text(entity.title, 120).strip() or username,
                                    "kind": "channel" if entity.broadcast else "group",
                                })
                                break
                finally:
                    await _disconnect(client)
        except Exception as error:
            raise _failure(error) from None
        return {"items": list(entries.values()), "truncated": inspected > DIALOG_LIMIT}


async def delete_session(owner: str) -> dict:
    async with _state_lock:
        await _expire_if_due()
        if _managed_externally():
            raise AccountError(409, "当前连接由服务器环境变量管理，请在服务器调整。")
        if _pending:
            raise AccountError(409, "请先完成或取消当前授权，再断开账号。")
        config = _config()
        try:
            with _guard(config["session_path"]):
                _remove_files(config["session_path"])
                _remember("not_authorized", config)
        except Exception as error:
            raise _failure(error) from None
        return _public(owner, status="disconnected")


async def shutdown() -> None:
    async with _state_lock:
        await _discard()
