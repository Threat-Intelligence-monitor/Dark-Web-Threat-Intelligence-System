from __future__ import annotations

import asyncio
from getpass import getpass
import json
import logging
import os
from pathlib import Path
import re
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from darkweb_collector.telegram_collector import account_paths, file_lock, load_account_config, parse_proxy


def _protect(path: Path) -> None:
    if os.name != "nt":
        path.chmod(0o700 if path.is_dir() else 0o600)
        return
    command = """
$ErrorActionPreference = 'Stop'
$target = $env:TELEGRAM_SECRET_TARGET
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
if ([System.IO.Directory]::Exists($target)) {
    [System.IO.Directory]::SetAccessControl($target, $acl)
} else {
    [System.IO.File]::SetAccessControl($target, $acl)
}
"""
    result = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command],
                            env={**os.environ, "TELEGRAM_SECRET_TARGET": str(path)},
                            capture_output=True, check=False, timeout=30)
    if result.returncode:
        raise RuntimeError("无法收紧本地会话目录权限，已停止登录。")


async def _login(config: dict) -> None:
    try:
        from telethon import TelegramClient
        from telethon.errors import SessionPasswordNeededError
    except ImportError:
        raise RuntimeError("请先安装 darkweb_collector/requirements-telegram.txt 中的可选依赖。") from None
    client = TelegramClient(str(config["session_path"]), config["api_id"], config["api_hash"], proxy=config["proxy"],
                            receive_updates=False, timeout=15, request_retries=1, connection_retries=1,
                            flood_sleep_threshold=0, auto_reconnect=False)
    try:
        await client.connect()
        if not await client.is_user_authorized():
            phone = getpass("Telegram 手机号（含国际区号，输入不回显）：").strip()
            sent = await client.send_code_request(phone)
            code = getpass("Telegram 登录验证码（输入不回显）：").strip()
            try:
                await client.sign_in(phone=phone, code=code, phone_code_hash=sent.phone_code_hash)
            except SessionPasswordNeededError:
                await client.sign_in(password=getpass("Telegram 两步验证密码（输入不回显）："))
        if not await client.is_user_authorized():
            raise RuntimeError("登录未完成。")
    finally:
        await client.disconnect()


def main() -> int:
    if not sys.stdin.isatty():
        print("请在服务器本地交互终端运行本脚本；不要通过命令参数或聊天发送凭据。", file=sys.stderr)
        return 2
    logging.getLogger("telethon").setLevel(logging.CRITICAL)
    config_path, default_session = account_paths()
    if config_path.parent != config_path.parent.resolve():
        print("Telegram 专属凭据目录不能是指向其他目录的链接。", file=sys.stderr)
        return 2
    try:
        existing = load_account_config()
    except RuntimeError:
        existing = {}
    api_id = str(os.environ.get("TELEGRAM_API_ID") or existing.get("api_id") or getpass("Telegram API ID（输入不回显）：")).strip()
    api_hash = str(os.environ.get("TELEGRAM_API_HASH") or existing.get("api_hash") or getpass("Telegram API Hash（输入不回显）：")).strip()
    if not api_id.isdecimal() or not 0 < int(api_id) < 2**31 or not re.fullmatch(r"[0-9a-fA-F]{32}", api_hash):
        print("API ID 或 API Hash 格式不正确。", file=sys.stderr)
        return 2
    session = Path(os.environ.get("TELEGRAM_SESSION_PATH") or existing.get("session_path") or default_session).expanduser()
    if not session.is_absolute() or (os.name == "nt" and str(session).startswith("\\\\")):
        print("会话文件必须位于本地绝对路径。", file=sys.stderr)
        return 2
    if session.suffix != ".session":
        session = Path(str(session) + ".session")
    session = session.resolve()
    if not session.is_relative_to(config_path.parent.resolve()):
        print("本脚本仅在 DARKWEB_DATA_ROOT/secrets/telegram 下创建会话，请将 TELEGRAM_SESSION_PATH 指向此专属目录。", file=sys.stderr)
        return 2
    if any((parent / ".git").exists() for path in (config_path, session) for parent in path.parents):
        print("凭据和会话必须存放在 Git 工作区之外；请设置外部 DARKWEB_DATA_ROOT。", file=sys.stderr)
        return 2
    proxy_url = str(os.environ.get("TELEGRAM_PROXY_URL") or existing.get("proxy_url") or "").strip()
    old_umask = os.umask(0o077)
    try:
        for directory in {config_path.parent, session.parent}:
            directory.mkdir(parents=True, exist_ok=True, mode=0o700)
            _protect(directory)
        for suffix in ("", "-journal", "-wal", "-shm"):
            existing_file = Path(str(session) + suffix)
            if existing_file.is_file():
                _protect(existing_file)
        config = {"api_id": int(api_id), "api_hash": api_hash, "session_path": session,
                  "proxy": parse_proxy(proxy_url)}
        with file_lock(Path(str(session) + ".lock")):
            asyncio.run(_login(config))
            temporary = config_path.with_suffix(".tmp")
            temporary.write_text(json.dumps({"api_id": config["api_id"], "api_hash": api_hash,
                                             "session_path": str(session), "proxy_url": proxy_url}, ensure_ascii=False), encoding="utf-8")
            _protect(temporary)
            temporary.replace(config_path)
            _protect(session)
        print("本地登录成功，凭据和会话已写入受保护的本地目录。界面将在首次采集时验证授权状态。")
        return 0
    except KeyboardInterrupt:
        print("登录已取消。", file=sys.stderr)
    except Exception as exc:
        print(f"登录未完成（{type(exc).__name__}）。请检查依赖、网络、账号状态及本地目录权限。", file=sys.stderr)
    finally:
        os.umask(old_umask)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
