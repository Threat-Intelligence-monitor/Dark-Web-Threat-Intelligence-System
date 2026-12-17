from __future__ import annotations

import asyncio
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from html.parser import HTMLParser
import importlib.util
import json
import logging
import os
from pathlib import Path
from queue import Empty, Full, Queue
import re
from threading import Event, RLock, Thread
import time
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, unquote, urljoin, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from darkweb_collector.storage_paths import data_root
from darkweb_collector.telegram_thumbnails import (
    PREVIEW_MEDIA_TYPES, THUMBNAIL_DOWNLOAD_MAX_BYTES, THUMBNAIL_MAX_SIDE, THUMBNAIL_SOURCE_MAX_SIDE, encode_thumbnail,
)


logger = logging.getLogger(__name__)
MAX_RESPONSE_BYTES = 2 * 1024 * 1024
MAX_PREVIEW_PAGES = 5
SCAN_TIMEOUT_SECONDS = 90
LEASE_SECONDS = 900
_worker: Thread | None = None
_stop = Event()
_worker_lock = RLock()
_queue: Queue = Queue(maxsize=8)
_current_run: dict[str, str] | None = None
_account_authorization = "unchecked"
_account_verified_at = ""
_account_verified_config: tuple | None = None


class CollectionError(RuntimeError):
    def __init__(self, status: str, message: str, retry_after_seconds: int = 900, *, channel_status: str = ""):
        super().__init__(message)
        self.status = status
        self.retry_after_seconds = max(30, int(retry_after_seconds))
        self.channel_status = channel_status


def _store():
    from darkweb_collector import telegram_monitoring

    return telegram_monitoring


def _iso(value: datetime | str | None) -> str:
    if not value:
        return ""
    try:
        parsed = value if isinstance(value, datetime) else datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return parsed.replace(tzinfo=timezone.utc).isoformat() if parsed.tzinfo is None else parsed.astimezone(timezone.utc).isoformat()
    except (ValueError, TypeError, OverflowError):
        return ""


def account_paths() -> tuple[Path, Path]:
    directory = data_root() / "secrets" / "telegram"
    return directory / "account.json", directory / "account.session"


def load_account_config() -> dict[str, Any]:
    config_path, default_session = account_paths()
    payload: dict[str, Any] = {}
    try:
        if config_path.exists():
            if config_path.stat().st_size > 32768:
                raise ValueError("oversize")
            payload = json.loads(config_path.read_text(encoding="utf-8"))
            if not isinstance(payload, dict):
                raise ValueError("invalid document")
        api_id = str(os.environ.get("TELEGRAM_API_ID") or payload.get("api_id") or "").strip()
        api_hash = str(os.environ.get("TELEGRAM_API_HASH") or payload.get("api_hash") or "").strip()
        session = Path(os.environ.get("TELEGRAM_SESSION_PATH") or payload.get("session_path") or default_session).expanduser()
        proxy_url = str(os.environ.get("TELEGRAM_PROXY_URL") or payload.get("proxy_url") or "").strip()
        if not api_id or not api_hash:
            raise CollectionError("config_required", "尚未配置 Telegram API 凭据，请在服务器本地运行登录脚本。", 3600)
        if not api_id.isdecimal() or not 0 < int(api_id) < 2**31 or not re.fullmatch(r"[0-9a-fA-F]{32}", api_hash):
            raise ValueError("invalid credentials")
        if not session.is_absolute() or (os.name == "nt" and str(session).startswith("\\\\")):
            raise ValueError("invalid session path")
        if session.suffix != ".session":
            session = Path(str(session) + ".session")
        return {"api_id": int(api_id), "api_hash": api_hash, "session_path": session.resolve(),
                "proxy": parse_proxy(proxy_url), "proxy_url": proxy_url}
    except CollectionError:
        raise
    except (OSError, ValueError, TypeError):
        raise CollectionError("config_required", "Telegram 本地账号配置无效，请检查本地配置或环境变量。", 3600) from None


def parse_proxy(value: str) -> dict[str, Any] | None:
    if not value:
        return None
    parsed = urlsplit(value)
    if (parsed.scheme not in {"http", "socks4", "socks5"} or not parsed.hostname or not parsed.port
            or parsed.path not in {"", "/"} or parsed.query or parsed.fragment):
        raise ValueError("invalid Telegram proxy")
    return {"proxy_type": parsed.scheme, "addr": parsed.hostname, "port": parsed.port,
            "username": unquote(parsed.username or "") or None,
            "password": unquote(parsed.password or "") or None, "rdns": True}


@contextmanager
def file_lock(path: Path):
    """Nonblocking OS lock, also used by the local login command."""
    path.parent.mkdir(parents=True, exist_ok=True)
    stream = path.open("a+b")
    acquired = False
    try:
        if stream.tell() == 0:
            stream.write(b"0")
            stream.flush()
        stream.seek(0)
        try:
            if os.name == "nt":
                import msvcrt

                msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(stream.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            acquired = True
        except OSError:
            raise CollectionError("deferred", "Telegram 采集或本地登录正在占用会话，请稍后重试。", 60) from None
        yield
    finally:
        if acquired:
            stream.seek(0)
            if os.name == "nt":
                import msvcrt

                msvcrt.locking(stream.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl

                fcntl.flock(stream.fileno(), fcntl.LOCK_UN)
        stream.close()


class _Node:
    def __init__(self, tag: str = "", attrs: dict | None = None):
        self.tag = tag
        self.attrs = attrs or {}
        self.children: list[_Node | str] = []


class _PreviewHTML(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.root = _Node()
        self.stack = [self.root]
        self.count = 0

    def handle_starttag(self, tag, attrs):
        self.count += 1
        if self.count > 30000 or len(self.stack) > 128:
            raise CollectionError("unavailable", "公开预览页面结构超出解析限制。")
        node = _Node(tag, dict(attrs))
        self.stack[-1].children.append(node)
        if tag not in {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source", "track", "wbr"}:
            self.stack.append(node)

    def handle_endtag(self, tag):
        for index in range(len(self.stack) - 1, 0, -1):
            if self.stack[index].tag == tag:
                del self.stack[index:]
                break

    def handle_data(self, data):
        self.stack[-1].children.append(data)


def _nodes(root: _Node, class_name: str = "", tag: str = ""):
    pending = [root]
    while pending:
        node = pending.pop()
        if (not class_name or class_name in node.attrs.get("class", "").split()) and (not tag or node.tag == tag):
            yield node
        pending.extend(child for child in reversed(node.children) if isinstance(child, _Node))


def _text(node: _Node | None) -> str:
    if node is None:
        return ""
    parts, pending = [], [node]
    while pending:
        current = pending.pop()
        if isinstance(current, str):
            parts.append(current)
        elif current.tag == "br":
            parts.append("\n")
        elif current.tag not in {"script", "style"}:
            pending.extend(reversed(current.children))
    return "".join(parts).strip()


def _counter(value: str) -> int:
    match = re.fullmatch(r"([0-9]+(?:\.[0-9]+)?)([KMB]?)", value.replace(",", "").strip().upper())
    return int(float(match[1]) * {"": 1, "K": 1000, "M": 1000000, "B": 1000000000}[match[2]]) if match else 0


def _thumbnail_url(attachment: _Node, media_type: str) -> str:
    candidates = []
    if media_type == "photo":
        styled_nodes = [attachment]
    elif media_type == "video":
        candidates.extend(node.attrs.get("poster", "") for node in _nodes(attachment, tag="video"))
        styled_nodes = list(_nodes(attachment, "tgme_widget_message_video_thumb"))
    else:
        return ""
    for node in styled_nodes:
        match = re.search(r'''(?:^|;)\s*background(?:-image)?\s*:\s*url\(\s*(['"]?)([^'"()\s]+)\1\s*\)''',
                          node.attrs.get("style", ""), flags=re.IGNORECASE)
        if match:
            candidates.append(match[2])
    for candidate in candidates:
        safe_url = _store().safe_thumbnail_url(candidate)
        if safe_url:
            return safe_url
    return ""


def parse_public_preview(html: str, username: str) -> list[dict[str, Any]]:
    messages, _ = _parse_public_channel(html, username)
    return messages


def _parse_public_channel(html: str, username: str) -> tuple[list[dict[str, Any]], str | None]:
    parser = _PreviewHTML()
    parser.feed(html)
    avatar = None
    for header in _nodes(parser.root, "tgme_header_link", "a"):
        if header.attrs.get("href", "").rstrip("/").lower() != f"https://t.me/{username}":
            continue
        for node in _nodes(header, "tgme_page_photo_image"):
            for image in _nodes(node, tag="img"):
                if avatar := _store().safe_thumbnail_url(image.attrs.get("src")):
                    break
            if avatar:
                break
        break
    result = []
    for node in _nodes(parser.root, "tgme_widget_message"):
        post = re.fullmatch(r"([A-Za-z][A-Za-z0-9_]{3,31})/([1-9][0-9]{0,11})", node.attrs.get("data-post", ""))
        if not post or post[1].lower() != username.lower():
            continue
        date_link = next(_nodes(node, "tgme_widget_message_date"), None)
        timestamp = next((item for item in _nodes(date_link or node, tag="time") if item.attrs.get("datetime")), None)
        published_at = _iso(timestamp.attrs.get("datetime") if timestamp else None)
        if not published_at:
            continue
        body = next(_nodes(node, "tgme_widget_message_text"), None)
        sender = next(_nodes(node, "tgme_widget_message_owner_name"), None)
        media = []
        for class_name, media_type in (("tgme_widget_message_photo_wrap", "photo"),
                                       ("tgme_widget_message_video_player", "video"),
                                       ("tgme_widget_message_voice_player", "voice"),
                                       ("tgme_widget_message_document_wrap", "document"),
                                       ("tgme_widget_message_sticker", "sticker")):
            for attachment in _nodes(node, class_name):
                item = {"type": media_type}
                title = next(_nodes(attachment, "tgme_widget_message_document_title"), None)
                if title:
                    item["file_name"] = _text(title)[:255]
                preview_url = _thumbnail_url(attachment, media_type)
                if preview_url:
                    item["preview_url"] = preview_url
                media.append(item)
        forward = {}
        forwarded = next(_nodes(node, "tgme_widget_message_forwarded_from"), None)
        if forwarded:
            for anchor in _nodes(forwarded, tag="a"):
                href = urlsplit(anchor.attrs.get("href", ""))
                match = re.fullmatch(r"/([A-Za-z][A-Za-z0-9_]{3,31})(?:/([1-9][0-9]*))?/?", href.path)
                if href.scheme == "https" and href.netloc == "t.me" and match:
                    forward = {"source_username": match[1].lower(), "source_title": _text(anchor)[:160],
                               "message_id": int(match[2]) if match[2] else None}
                    break
        result.append({"message_id": int(post[2]), "published_at": published_at, "text": _text(body),
                       "sender_name": _text(sender)[:160], "sender_username": username,
                       "public_url": f"https://t.me/{username}/{post[2]}", "media": media[:20], "forward": forward,
                       "public_counters": {"views": _counter(_text(next(_nodes(node, "tgme_widget_message_views"), None)))}})
    return result, avatar or None


def _validate_preview_url(value: str, username: str) -> None:
    parsed = urlsplit(value)
    query = parse_qs(parsed.query, keep_blank_values=True)
    if (parsed.scheme != "https" or parsed.netloc != "t.me" or parsed.path.rstrip("/") != f"/s/{username}"
            or parsed.fragment or set(query) - {"before"}
            or any(len(values) != 1 or not re.fullmatch(r"[1-9][0-9]{0,11}", values[0]) for values in query.values())):
        raise CollectionError("unavailable", "该来源未提供可读取的公开网页历史；公开群组可尝试账号模式。", 3600)


class _PreviewRedirect(HTTPRedirectHandler):
    def __init__(self, username: str):
        self.username = username

    def redirect_request(self, request, fp, code, msg, headers, newurl):
        _validate_preview_url(urljoin(request.full_url, newurl), self.username)
        return super().redirect_request(request, fp, code, msg, headers, newurl)


def _retry_after(value: str | None) -> int:
    try:
        return max(60, int(value or "900"))
    except ValueError:
        try:
            return max(60, int((parsedate_to_datetime(value) - datetime.now(timezone.utc)).total_seconds()))
        except (ValueError, TypeError, OverflowError):
            return 900


def _fetch_preview(username: str, before: int | None, deadline: float, stop_event: Event) -> str:
    url = f"https://t.me/s/{username}" + (f"?before={before}" if before else "")
    _validate_preview_url(url, username)
    request = Request(url, headers={"User-Agent": "DWTI-TelegramMonitor/1.0", "Accept": "text/html", "Accept-Encoding": "identity"})
    try:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError
        with build_opener(_PreviewRedirect(username)).open(request, timeout=min(12, remaining)) as response:
            _validate_preview_url(response.geturl(), username)
            if response.headers.get_content_type() not in {"text/html", "application/xhtml+xml"}:
                raise CollectionError("unavailable", "来源返回了无法解析的公开预览页面。")
            chunks, size = [], 0
            while True:
                if stop_event.is_set():
                    raise CollectionError("cancelled", "Telegram 监测已停止。", 60)
                if time.monotonic() >= deadline:
                    raise TimeoutError
                chunk = response.read1(65536)
                size += len(chunk)
                if size > MAX_RESPONSE_BYTES:
                    raise CollectionError("unavailable", "公开预览响应超出大小限制。")
                if not chunk:
                    break
                chunks.append(chunk)
            return b"".join(chunks).decode("utf-8", errors="replace")
    except HTTPError as exc:
        if exc.code == 429:
            raise CollectionError("rate_limited", "Telegram 公开预览请求受到限流，已安排退避。", _retry_after(exc.headers.get("Retry-After"))) from None
        if exc.code in {401, 403, 404, 410}:
            if before is not None:
                raise CollectionError("failed", f"Telegram 历史分页返回 HTTP {exc.code}，本轮采集未完成。") from None
            if exc.code in {401, 403}:
                raise CollectionError("restricted", f"公开预览返回 HTTP {exc.code}，当前网页访问受限。", 3600,
                                      channel_status="web_restricted") from None
            raise CollectionError("unavailable", f"公开预览返回 HTTP {exc.code}，当前无法读取网页历史。", 3600,
                                  channel_status="web_unavailable") from None
        raise CollectionError("failed", "Telegram 公开预览服务暂时不可用。") from None
    except (URLError, TimeoutError, OSError):
        raise CollectionError("failed", "无法连接 Telegram 公开预览或请求超时，请检查服务器网络。") from None


def collect_public_preview(source: dict[str, Any], stop_event: Event | None = None) -> tuple[list[dict], dict]:
    stop_event = stop_event or Event()
    username = _store().normalize_source_username(source["username"])
    limit = min(500, max(1, int(source.get("max_messages") or 100)))
    last_id = int(source.get("last_message_id") or 0)
    deadline = time.monotonic() + SCAN_TIMEOUT_SECONDS
    collected: dict[int, dict] = {}
    avatar_url = None
    before, pages, reached_cursor = None, 0, False
    for _ in range(MAX_PREVIEW_PAGES):
        if stop_event.is_set():
            raise CollectionError("cancelled", "Telegram 监测已停止。", 60)
        messages, avatar = _parse_public_channel(_fetch_preview(username, before, deadline, stop_event), username)
        pages += 1
        if pages == 1:
            avatar_url = avatar
        if not messages:
            if pages == 1:
                raise CollectionError("unavailable", "未读到可验证的公开网页历史；不能据此认定该来源没有消息。", 3600,
                                      channel_status="web_unavailable")
            break
        minimum = min(row["message_id"] for row in messages)
        if before is not None and minimum >= before:
            break
        collected.update((row["message_id"], row) for row in messages)
        reached_cursor = bool(last_id and minimum <= last_id)
        if reached_cursor or len(collected) >= limit or minimum <= 1:
            break
        before = minimum
        if stop_event.wait(2):
            raise CollectionError("cancelled", "Telegram 监测已停止。", 60)
    rows = sorted(collected.values(), key=lambda row: row["message_id"])[-limit:]
    return rows, {"coverage": "public_recent_window", "coverage_limited": True, "pages": pages, "avatar_url": avatar_url,
                  "possible_gap": bool(last_id and rows and not reached_cursor),
                  "window_min_id": min((row["message_id"] for row in rows), default=0),
                  "window_max_id": max((row["message_id"] for row in rows), default=0),
                  "coverage_note": "仅覆盖公开网页的有界近期窗口，不保证完整历史；不下载附件，不识别图片文字。"}


def _telethon_message(message, username: str) -> dict[str, Any]:
    sender = getattr(message, "sender", None)
    sender_name = getattr(message, "post_author", None) or getattr(sender, "title", None) or " ".join(
        value for value in (getattr(sender, "first_name", None), getattr(sender, "last_name", None)) if value)
    media = []
    if getattr(message, "media", None):
        media_type = next((name for name in ("photo", "video", "voice", "audio", "sticker", "document", "poll", "web_preview")
                           if getattr(message, name, None)), "other")
        item = {"type": media_type}
        file = getattr(message, "file", None)
        if file:
            item.update({"file_name": getattr(file, "name", None), "mime_type": getattr(file, "mime_type", None),
                         "size": getattr(file, "size", None)})
        media.append(item)
    forward = {}
    forwarded = getattr(message, "forward", None)
    origin = getattr(forwarded, "chat", None)
    origin_username = getattr(origin, "username", None)
    if origin_username:
        forward = {"source_username": origin_username, "source_title": getattr(origin, "title", ""),
                   "message_id": getattr(message.fwd_from, "channel_post", None)}
    return {"message_id": message.id, "album_id": getattr(message, "grouped_id", None),
            "published_at": _iso(message.date), "edited_at": _iso(getattr(message, "edit_date", None)),
            "text": getattr(message, "message", None) or "", "sender_name": sender_name, "sender_username": getattr(sender, "username", ""),
            "public_url": f"https://t.me/{username}/{message.id}", "media": media, "forward": forward,
            "public_counters": {"views": getattr(message, "views", 0) or 0, "forwards": getattr(message, "forwards", 0) or 0,
                                "replies": getattr(getattr(message, "replies", None), "replies", 0)}}


def _check_thumbnail_size(downloaded: int, _total: int) -> None:
    if downloaded > THUMBNAIL_DOWNLOAD_MAX_BYTES:
        raise ValueError("Telegram thumbnail exceeds size limit")


def _account_thumbnail_candidates(message):
    from telethon.tl import types

    media = message.media
    if isinstance(media, types.MessageMediaPhoto):
        candidates = [(media.photo, message)]
    elif isinstance(media, types.MessageMediaDocument):
        candidates = [(getattr(media, "video_cover", None), None), (media.document, message)]
    elif isinstance(media, types.MessageMediaWebPage) and isinstance(media.webpage, types.WebPage):
        candidates = [(media.webpage.photo, None), (media.webpage.document, None)]
    else:
        return []

    ranked = []
    for asset, request_target in candidates:
        if isinstance(asset, types.Photo):
            sizes = asset.sizes
        elif isinstance(asset, types.Document):
            sizes = asset.thumbs or []
        else:
            continue
        for thumb in sizes:
            if isinstance(thumb, types.PhotoCachedSize):
                length = len(thumb.bytes)
            elif isinstance(thumb, types.PhotoSize):
                length = thumb.size
            elif isinstance(thumb, types.PhotoSizeProgressive):
                length = max(thumb.sizes, default=0)
            else:
                continue
            if (not 0 < length <= THUMBNAIL_DOWNLOAD_MAX_BYTES or not re.fullmatch(r"[a-z]", thumb.type)
                    or not 0 < min(thumb.w, thumb.h) <= max(thumb.w, thumb.h) <= THUMBNAIL_SOURCE_MAX_SIDE):
                continue
            ranked.append(((min(max(thumb.w, thumb.h), THUMBNAIL_MAX_SIDE), -length), request_target or asset, thumb))
    return sorted(ranked, key=lambda item: item[0], reverse=True)


async def _account_thumbnail(client, message, deadline: float) -> str:
    from telethon.errors import FloodWaitError
    from telethon.tl.types import PhotoCachedSize

    for _, target, thumb in _account_thumbnail_candidates(message)[:3]:
        if isinstance(thumb, PhotoCachedSize):
            content = thumb.bytes
        else:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                continue
            try:
                content = await asyncio.wait_for(
                    client.download_media(target, file=bytes, thumb=thumb.type, progress_callback=_check_thumbnail_size),
                    timeout=min(8.0, remaining),
                )
            except FloodWaitError:
                raise
            except Exception as exc:
                logger.debug("Telegram thumbnail unavailable (%s)", type(exc).__name__)
                continue
        preview = encode_thumbnail(content)
        if preview:
            return preview
    return ""


async def _fill_account_thumbnails(client, entries: list, deadline: float, stop_event: Event) -> dict:
    for message, attachment in entries:
        if stop_event.is_set():
            raise CollectionError("cancelled", "Telegram 监测已停止。", 60)
        if time.monotonic() >= deadline:
            break
        preview = await _account_thumbnail(client, message, deadline)
        if preview:
            attachment["preview_url"] = preview
    count = sum(bool(attachment.get("preview_url")) for _, attachment in entries)
    return {"previews_saved": count, "previews_missing": len(entries) - count} if entries else {}


async def _complete_boundary_albums(client, entity, messages: list, reverse: bool) -> list:
    if not messages:
        return messages
    oldest, newest = (messages[0], messages[-1]) if reverse else (messages[-1], messages[0])
    found_ids = {item.id for item in messages}
    groups = [getattr(item, "grouped_id", None) for item in messages]
    expected = {}
    for edge, direction in ((oldest, -1), (newest, 1)):
        group = getattr(edge, "grouped_id", None)
        missing = _store().ALBUM_MAX_ITEMS - groups.count(group) if group else 0
        for offset in range(1, missing + 1):
            candidate = edge.id + offset * direction
            if 0 < candidate < 2**31 and candidate not in found_ids:
                expected[candidate] = group
    if not expected:
        return messages
    try:
        siblings = await asyncio.wait_for(client.get_messages(entity, ids=sorted(expected)), timeout=8)
    except TimeoutError:
        return messages
    messages.extend(item for item in siblings if item is not None and item.date
                    and item.id in expected and expected[item.id] == getattr(item, "grouped_id", None))
    return sorted(messages, key=lambda item: item.id, reverse=not reverse)


async def _account_avatar(client, entity, source: dict, deadline: float) -> dict:
    from telethon.errors import FloodWaitError
    from telethon.tl.types import ChatPhoto, ChatPhotoEmpty

    photo = getattr(entity, "photo", None)
    if isinstance(photo, ChatPhotoEmpty):
        return {"avatar_url": ""} if source.get("avatar_url") else {}
    if not isinstance(photo, ChatPhoto) or not photo.photo_id:
        return {}
    revision = str(photo.photo_id)
    if source.get("avatar_url") and source.get("avatar_revision") == revision:
        return {}
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        return {}
    try:
        content = await asyncio.wait_for(client.download_profile_photo(entity, file=bytes, download_big=False),
                                         timeout=min(8, remaining))
        if avatar := encode_thumbnail(content):
            return {"avatar_url": avatar, "avatar_revision": revision}
    except FloodWaitError:
        raise
    except Exception as exc:
        logger.debug("Telegram channel avatar unavailable (%s)", type(exc).__name__)
    return {}


async def _collect_account(source: dict[str, Any], config: dict, stop_event: Event) -> tuple[list[dict], dict]:
    global _account_authorization, _account_verified_at, _account_verified_config
    try:
        from telethon import TelegramClient
        from telethon.tl.types import Channel, ChannelForbidden
    except ImportError:
        raise CollectionError("config_required", "账号模式需要安装可选的 Telegram 采集依赖。", 3600) from None
    started = time.monotonic()
    store = _store()
    username = store.normalize_source_username(source["username"])
    client = TelegramClient(str(config["session_path"]), config["api_id"], config["api_hash"], proxy=config["proxy"],
                            timeout=12, request_retries=1, connection_retries=1, retry_delay=1,
                            auto_reconnect=False, flood_sleep_threshold=0, receive_updates=False,
                            base_logger=logger.getChild("account"))
    try:
        await client.connect()
        if not await client.is_user_authorized():
            _account_authorization = "unauthorized"
            _account_verified_config = (config["api_id"], config["api_hash"], str(config["session_path"]))
            _account_verified_at = datetime.now(timezone.utc).isoformat()
            raise CollectionError("config_required", "Telegram 会话尚未登录或已失效，请在服务器本地重新登录。", 3600)
        _account_authorization = "authorized"
        _account_verified_at = datetime.now(timezone.utc).isoformat()
        _account_verified_config = (config["api_id"], config["api_hash"], str(config["session_path"]))
        entity = await client.get_entity(username)
        if isinstance(entity, ChannelForbidden):
            if entity.until_date:
                raise CollectionError("restricted", f"当前采集账号被该频道封禁，截止时间 {_iso(entity.until_date)}。", 3600,
                                      channel_status="account_banned")
            raise CollectionError("restricted", "Telegram 返回 ChannelForbidden，当前采集账号无法访问该频道。", 3600)
        public_names = {str(getattr(entity, "username", "") or "").lower()}
        public_names.update(str(getattr(item, "username", "") or "").lower()
                            for item in getattr(entity, "usernames", None) or [] if getattr(item, "active", False))
        if not isinstance(entity, Channel) or username not in public_names or not (entity.broadcast or entity.megagroup):
            raise CollectionError("unavailable", "来源必须是公开频道或公开超级群，不能使用个人账号或私有会话。", 3600)
        if entity.restricted and any(
            reason.platform == "all" and reason.reason not in {"", "sensitive"}
            for reason in entity.restriction_reason or []
        ):
            raise CollectionError("restricted", "Telegram 标记了该频道的全平台访问限制。", 3600,
                                  channel_status="platform_restricted")
        history = source.get("history")
        limit = min(500, max(1, int(source.get("max_messages") or 100)))
        last_id = int(source.get("last_message_id") or 0)
        if history:
            limit = history["history_limit"]
            history_start = datetime.fromisoformat(history["history_from"] + "T00:00:00+08:00")
            history_end = datetime.fromisoformat(history["history_to"] + "T00:00:00+08:00") + timedelta(days=1)
            window = {"offset_date": history_end}
        else:
            window = {"min_id": last_id, "reverse": bool(last_id)}
        fetched = []
        async for message in client.iter_messages(entity, limit=limit, wait_time=2, **window):
            if stop_event.is_set():
                raise CollectionError("cancelled", "Telegram 监测已停止。", 60)
            if not message.date or not message.id:
                continue
            if history:
                published = message.date if message.date.tzinfo else message.date.replace(tzinfo=timezone.utc)
                if published < history_start:
                    break
                if published >= history_end:
                    continue
            fetched.append(message)
        limit_reached = len(fetched) >= limit
        if time.monotonic() < started + SCAN_TIMEOUT_SECONDS - 16:
            fetched = await _complete_boundary_albums(client, entity, fetched, reverse=bool(last_id and not history))
        if history:
            fetched = [message for message in fetched if history_start <= (
                message.date if message.date.tzinfo else message.date.replace(tzinfo=timezone.utc)
            ) < history_end]
        messages = [_telethon_message(message, username) for message in fetched]
        captions = store.album_captions(messages)
        with_media = []
        for message, record in zip(fetched, messages):
            media = record["media"]
            text = captions.get(record["album_id"], record["text"])
            if media and media[0]["type"] in PREVIEW_MEDIA_TYPES and store.message_in_scope(text, source):
                with_media.append((message, media[0]))
        thumbnail_deadline = min(time.monotonic() + 45, started + SCAN_TIMEOUT_SECONDS - 7)
        avatar = await _account_avatar(client, entity, source, thumbnail_deadline) if not stop_event.is_set() else {}
        previews = await _fill_account_thumbnails(client, with_media, thumbnail_deadline, stop_event)
        if history:
            return messages, {"coverage": "public_account_backfill", "coverage_limited": True,
                              "batch_limit_reached": limit_reached, "incremental": False, **previews, **avatar}
        return messages, {"coverage": "public_account_history", "coverage_limited": True,
                          "batch_limit_reached": limit_reached, "incremental": bool(last_id),
                          "coverage_note": "仅读取手动添加的公开来源；首次获取近期消息，后续按消息序号增量。保留可用的静态预览图。",
                          **previews, **avatar}
    except CollectionError:
        raise
    except Exception as exc:
        name = type(exc).__name__
        if name in {"FloodWaitError", "FloodPremiumWaitError"}:
            raise CollectionError("rate_limited", "Telegram 账号受到限流，已按服务端要求安排退避。", int(getattr(exc, "seconds", 900))) from None
        if name in {"AuthKeyUnregisteredError", "SessionRevokedError", "SessionExpiredError", "UserDeactivatedError", "UserDeactivatedBanError"}:
            _account_authorization = "unauthorized"
            _account_verified_config = (config["api_id"], config["api_hash"], str(config["session_path"]))
            _account_verified_at = datetime.now(timezone.utc).isoformat()
            raise CollectionError("config_required", "Telegram 会话不可用，请在服务器本地检查账号登录状态。", 3600) from None
        # Telethon wraps USERNAME_NOT_OCCUPIED in ValueError during get_entity().
        cause = type(exc.__cause__).__name__
        if "UsernameNotOccupiedError" in {name, cause}:
            raise CollectionError("link_invalid", "Telegram 返回 USERNAME_NOT_OCCUPIED，该公开用户名当前未被占用。", 3600) from None
        if "UsernameInvalidError" in {name, cause}:
            raise CollectionError("link_invalid", "Telegram 返回 USERNAME_INVALID，该公开用户名无效。", 3600) from None
        if name == "ChannelPrivateError":
            raise CollectionError("restricted", "Telegram 返回 CHANNEL_PRIVATE，当前采集账号无权访问该频道。", 3600) from None
        if name == "ChatAdminRequiredError":
            raise CollectionError("restricted", "Telegram 要求频道管理员权限，当前采集账号无法读取。", 3600) from None
        if name == "ChannelPublicGroupNaError":
            raise CollectionError("unavailable", "Telegram 返回 CHANNEL_PUBLIC_GROUP_NA，该频道当前不可用。", 3600) from None
        if name == "ChannelInvalidError":
            raise CollectionError("unavailable", "Telegram 返回 CHANNEL_INVALID，本轮无法验证频道可用性。", 3600,
                                  channel_status="unknown") from None
        if isinstance(exc, ImportError):
            raise CollectionError("config_required", "Telegram 账号或代理依赖缺失，请安装可选依赖。", 3600) from None
        raise CollectionError("failed", "Telegram 账号采集未完成，请检查本地网络及账号可用状态。") from None
    finally:
        try:
            await asyncio.wait_for(client.disconnect(), timeout=5)
        except Exception:
            pass


def collect_account(source: dict[str, Any], stop_event: Event | None = None) -> tuple[list[dict], dict]:
    config = load_account_config()
    if not config["session_path"].is_file():
        raise CollectionError("config_required", "未找到 Telegram 本地登录会话，请先在服务器运行登录脚本。", 3600)
    with file_lock(Path(str(config["session_path"]) + ".lock")):
        try:
            return asyncio.run(asyncio.wait_for(_collect_account(source, config, stop_event or Event()), timeout=SCAN_TIMEOUT_SECONDS))
        except TimeoutError:
            raise CollectionError("failed", "Telegram 账号采集超时，本次未推进增量位置。") from None


def status() -> dict[str, Any]:
    configured, session_present, config_state = False, False, "config_required"
    authorization, verified_at = "unchecked", ""
    try:
        config = load_account_config()
        configured, session_present = True, config["session_path"].is_file()
        config_state = "configured" if session_present else "session_missing"
        if (config["api_id"], config["api_hash"], str(config["session_path"])) == _account_verified_config:
            authorization, verified_at = _account_authorization, _account_verified_at
    except CollectionError:
        pass
    dependency_available = importlib.util.find_spec("telethon") is not None
    with _worker_lock:
        running = bool(_worker and _worker.is_alive())
        return {"worker_running": running, "stopping": running and _stop.is_set(), "queued": _queue.qsize(),
                "current_run": dict(_current_run) if _current_run else None,
                "public_preview": {"ready": True, "coverage": "public_recent_window", "max_pages": MAX_PREVIEW_PAGES},
                "account": {"configured": configured, "session_present": session_present,
                            "dependency_available": dependency_available, "state": config_state,
                            "authorization": authorization, "verified_at": verified_at,
                            "ready": bool(configured and session_present and dependency_available and authorization == "authorized")},
                "attachment_downloads": False}


def _finish_error(source_id: str, run_id: str, error: CollectionError, *, history: dict | None = None,
                  checked_mode: str = "") -> None:
    try:
        _store().finish_run(source_id, run_id, status=error.status, error=str(error),
                            retry_after_seconds=error.retry_after_seconds, history=history,
                            channel_status=error.channel_status, checked_mode=checked_mode)
    except Exception as exc:
        logger.warning("Telegram run finalization failed (%s)", type(exc).__name__)


def _backoff_state() -> dict[str, float]:
    try:
        payload = json.loads((data_root() / "run" / "telegram-backoff.json").read_text(encoding="utf-8"))
        return {mode: float(value) for mode, value in payload.items() if mode in {"telegram", "public_preview"}}
    except (OSError, ValueError, TypeError, AttributeError):
        return {}


def _collect_with_backoff(source: dict) -> tuple[list[dict], dict]:
    mode = source["mode"]
    backoff = _backoff_state()
    remaining = int(backoff.get(mode, 0) - time.time())
    if remaining > 0:
        raise CollectionError("rate_limited", "Telegram 采集通道处于服务端限流退避期，尚未发起新请求。", remaining + 1)
    try:
        return collect_account(source, _stop) if mode == "telegram" else collect_public_preview(source, _stop)
    except CollectionError as exc:
        if exc.status == "rate_limited":
            backoff[mode] = time.time() + exc.retry_after_seconds
            path = data_root() / "run" / "telegram-backoff.json"
            temporary = path.with_suffix(".tmp")
            temporary.write_text(json.dumps(backoff), encoding="utf-8")
            temporary.replace(path)
        raise


def _run_claimed(run_id: str, claimed_source: dict) -> None:
    source_id = claimed_source["id"]
    history = claimed_source.get("history")
    checked_mode = claimed_source["mode"]
    try:
        source = _store().get_source(source_id)
        if not source or not source.get("enabled") or _stop.is_set():
            raise CollectionError("cancelled", "来源已停用或 Telegram 监测已停止。", 60)
        checked_mode = source["mode"]
        if history:
            if source["mode"] != "telegram":
                raise CollectionError("config_required", "历史补采需要账号模式来源。")
            source["history"] = history
        _store().renew_lease(source_id, run_id, lease_seconds=LEASE_SECONDS)
        with file_lock(data_root() / "run" / "telegram-monitor.lock"):
            messages, coverage = _collect_with_backoff(source)
            if _stop.is_set():
                raise CollectionError("cancelled", "Telegram 监测已停止。", 60)
            _store().renew_lease(source_id, run_id, lease_seconds=LEASE_SECONDS)
            stats = _store().upsert_messages(source_id, messages, run_id=run_id)
            avatar_url = coverage.pop("avatar_url", None)
            avatar_revision = coverage.pop("avatar_revision", "")
            _store().finish_run(source_id, run_id, status="completed_limited", stats={**stats, **coverage},
                                last_message_id=stats.get("last_message_id"), history=history,
                                checked_mode=checked_mode, avatar_url=avatar_url, avatar_revision=avatar_revision)
    except CollectionError as exc:
        _finish_error(source_id, run_id, exc, history=history, checked_mode=checked_mode)
    except Exception as exc:
        logger.warning("Telegram scan failed (%s)", type(exc).__name__)
        _finish_error(source_id, run_id, CollectionError("failed", "采集或持久化未完成，本次未推进增量位置。"),
                      history=history)


def _worker_loop() -> None:
    global _current_run
    next_tick = 0.0
    try:
        while not _stop.is_set():
            claimed = None
            try:
                claimed = _queue.get_nowait()
            except Empty:
                if time.monotonic() >= next_tick:
                    next_tick = time.monotonic() + 15
                    try:
                        due = _store().due_source_ids()
                        if due and not _stop.is_set():
                            claimed = _store().start_run(due[0], force=False, lease_seconds=LEASE_SECONDS)
                    except Exception as exc:
                        logger.warning("Telegram scheduler tick skipped (%s)", type(exc).__name__)
            if claimed is None:
                _stop.wait(1)
                continue
            run_id, source = claimed
            with _worker_lock:
                _current_run = {"run_id": run_id, "source_id": source["id"]}
            try:
                _run_claimed(run_id, source)
            finally:
                with _worker_lock:
                    _current_run = None
            _stop.wait(3)
    finally:
        _cancel_queued()


def _cancel_queued() -> None:
    while True:
        try:
            run_id, source = _queue.get_nowait()
        except Empty:
            return
        _finish_error(source["id"], run_id, CollectionError("cancelled", "Telegram 监测停止，排队任务已取消。", 60),
                      history=source.get("history"))


def start_monitor() -> dict[str, Any]:
    global _worker
    with _worker_lock:
        if not _worker or not _worker.is_alive():
            _stop.clear()
            _worker = Thread(target=_worker_loop, name="telegram-monitoring", daemon=True)
            _worker.start()
    return status()


def stop_monitor(wait_seconds: float = 5) -> dict[str, Any]:
    with _worker_lock:
        _stop.set()
        worker = _worker
        _cancel_queued()
    if worker and worker.is_alive():
        worker.join(timeout=max(0, min(10, wait_seconds)))
    return status()


def queue_scan(source_id: str, *, history: dict | None = None) -> dict[str, str]:
    with _worker_lock:
        if _worker and _worker.is_alive() and _stop.is_set():
            raise _store().ScanBusyError("Telegram worker is stopping")
        if _queue.full():
            raise _store().ScanBusyError("Telegram scan queue is full")
        run_id, source = _store().start_run(source_id, force=True, lease_seconds=LEASE_SECONDS, history=history)
        try:
            start_monitor()
            _queue.put_nowait((run_id, source))
        except (Full, RuntimeError):
            _finish_error(source_id, run_id, CollectionError("failed", "无法启动 Telegram 排队任务。", 60),
                          history=history)
            raise
    return {"run_id": run_id, "source_id": source_id, "status": "queued"}
