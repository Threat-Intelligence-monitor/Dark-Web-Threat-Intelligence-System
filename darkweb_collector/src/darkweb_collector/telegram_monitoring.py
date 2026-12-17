"""Stored public Telegram messages, source schedules, and analyst review."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
import re
from threading import Lock
from typing import Any
from urllib.parse import urlsplit
import uuid

from darkweb_collector.db import get_db_connection
from darkweb_collector.telegram_country_labels import countries_for_message
from darkweb_collector.telegram_thumbnails import PREVIEW_MEDIA_TYPES, inline_thumbnail_area, inline_thumbnail_bytes


class NotFoundError(ValueError):
    pass


class ScanBusyError(RuntimeError):
    pass


SOURCE_MODES = {"public_preview", "telegram"}
ALBUM_MAX_ITEMS = 10
REVIEW_STATUSES = {"pending", "relevant", "false_positive"}
EVENT_TYPES = {"data_leak", "attack", "vulnerability", "other"}
VALUE_LEVELS = {"high", "medium", "low"}
OCR_STATUSES = ("unavailable", "pending", "processing", "done", "no_text", "failed")
_OCR_COLUMNS = {
    "ocr_status": "TEXT NOT NULL DEFAULT 'unavailable'",
    "ocr_text": "TEXT NOT NULL DEFAULT ''",
    "ocr_input_version": "TEXT NOT NULL DEFAULT ''",
    "ocr_content_version": "TEXT NOT NULL DEFAULT ''",
    "ocr_error": "TEXT NOT NULL DEFAULT ''",
    "ocr_images_processed": "INTEGER NOT NULL DEFAULT 0",
    "ocr_images_total": "INTEGER NOT NULL DEFAULT 0",
    "ocr_started_at": "TEXT NOT NULL DEFAULT ''",
    "ocr_updated_at": "TEXT NOT NULL DEFAULT ''",
}
MEDIA_TYPE_BITS = {"photo": 1, "video": 2, "document": 4, "audio": 8, "voice": 16, "sticker": 32, "other": 64}
TELEGRAM_THUMBNAIL_HOSTS = frozenset(
    [f"cdn{number}.cdn-telegram.org" for number in range(1, 6)] + ["cdn1.telesco.pe", "cdn4.telesco.pe"]
)
RUN_STATUSES = {
    "completed", "completed_limited", "unavailable", "config_required",
    "rate_limited", "failed", "cancelled", "deferred", "restricted", "link_invalid",
}
CHANNEL_STATUS_FROM_RUN = {
    "completed": "available",
    "completed_limited": "available",
    "restricted": "restricted",
    "link_invalid": "link_invalid",
    "unavailable": "unavailable",
}
_USERNAME = re.compile(r"[A-Za-z][A-Za-z0-9_]{4,31}")
_RESERVED = {
    "joinchat", "addlist", "addstickers", "addemoji", "setlanguage", "confirmphone",
    "share", "proxy", "socks", "login", "invoice", "boost", "contact", "apps",
}
_schema_lock = Lock()
_schema_ready: set[tuple] = set()


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _later(seconds: int) -> str:
    return (datetime.now(timezone.utc) + timedelta(seconds=seconds)).isoformat(timespec="seconds")


def _json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True)


def redact_text(value: Any, limit: int = 20000) -> str:
    text = str(value or "")
    text = re.sub(r"(?is)-----BEGIN [^-]*PRIVATE KEY-----.*?-----END [^-]*PRIVATE KEY-----", "[已隐藏私钥]", text)
    text = re.sub(r"(?im)\b(?:Cookie|Set-Cookie|Authorization)[\"']?\s*[:=]\s*[^\r\n]*", "[已隐藏认证信息]", text)
    text = re.sub(r"(?i)\bhttps?://[^\s/<>'\"]+@[^\s<>'\"]+", "[已隐藏认证网址]", text)
    text = re.sub(r"(?i)\bhttps?://[^\s<>'\"]+:[^:\s/<>'\"]+:[^:\s/<>'\"]+", "[已隐藏凭据组合]", text)
    text = re.sub(
        r"(?i)(?<![\w.+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"
        r"\s*[:|]\s*(?:\"[^\"\r\n]*\"|'[^'\r\n]*'|[^\s,;<>]+)",
        "[已隐藏邮箱口令组合]", text,
    )
    text = re.sub(r"(?:身份证(?:号(?:码)?)?|身份号码|银行卡(?:号)?|卡号)\s*[:：=]?\s*[0-9Xx][0-9Xx -]{5,35}",
                  "[已隐藏身份或银行卡信息]", text)
    text = re.sub(r"(?i)(?:手机号(?:码)?|联系电话|电话号码|电话|phone(?:\s*number)?|mobile(?:\s*number)?)"
                  r"\s*[:：=]?\s*\+?\d[\d ()-]{4,25}\d", "[已隐藏手机号]", text)
    text = re.sub(
        r"(?i)\b(?:password|passwd|pwd|api[_ -]?key|access[_ -]?token|auth[_ -]?token|"
        r"client[_ -]?secret|secret|token)\b\s*[\"']?\s*[:=]\s*(?:\"[^\"\r\n]*\"|'[^'\r\n]*'|[^\s,;<>]+)",
        "[已隐藏凭据]", text,
    )
    text = re.sub(r"(?:密码|口令|令牌|密钥)\s*[:：=]\s*[^\s,，;；<>]+", "[已隐藏凭据]", text)
    text = re.sub(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]+", "Bearer [已隐藏令牌]", text)
    text = re.sub(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9_-]{20,}|AKIA[A-Z0-9]{16})\b", "[已隐藏令牌]", text)
    text = re.sub(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b", "[已隐藏令牌]", text)
    text = re.sub(r"\b\d{6,12}:[A-Za-z0-9_-]{25,}\b", "[已隐藏令牌]", text)
    text = re.sub(r"(?<![\w.+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?![\w.-])", "[已隐藏邮箱]", text)
    text = re.sub(r"(?<!\d)\d{6}(?:18|19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx](?!\w)", "[已隐藏身份证]", text)
    text = re.sub(r"(?<!\d)(?:\+?86[- ]?)?1[3-9]\d{9}(?!\d)", "[已隐藏手机号]", text)
    text = re.sub(r"(?<!\w)\+\d[\d ()-]{7,18}\d(?!\d)", "[已隐藏手机号]", text)
    text = re.sub(r"(?<!\w)\d{3,4}[- ]\d{3,4}[- ]\d{3,4}(?!\d)", "[已隐藏手机号]", text)
    return text.replace("\x00", "")[:limit]


def normalize_source_username(value: Any) -> str:
    candidate = str(value or "").strip()
    if "://" in candidate:
        parsed = urlsplit(candidate)
        if (parsed.scheme != "https" or parsed.netloc.lower() != "t.me"
                or parsed.query or parsed.fragment):
            raise ValueError("仅支持 Telegram 公开用户名或 https://t.me/name 链接")
        path = re.fullmatch(r"/(?:s/)?([A-Za-z][A-Za-z0-9_]{4,31})/?", parsed.path)
        if path is None:
            raise ValueError("来源必须是公开频道或群组主页，不能使用消息或邀请链接")
        candidate = path.group(1)
    elif candidate.startswith("@"):
        candidate = candidate[1:]
    if not _USERNAME.fullmatch(candidate) or candidate.lower() in _RESERVED:
        raise ValueError("公开用户名需为 5-32 位字母、数字或下划线，并以字母开头")
    return candidate.lower()


def safe_thumbnail_url(value: Any) -> str:
    if not isinstance(value, str) or len(value) > 2048 or any(ord(char) <= 32 or ord(char) == 127 for char in value):
        return ""
    try:
        parsed = urlsplit(value)
        if (parsed.scheme != "https" or parsed.hostname not in TELEGRAM_THUMBNAIL_HOSTS
                or parsed.netloc.lower() != parsed.hostname or parsed.query or parsed.fragment
                or not re.fullmatch(r"/file/[A-Za-z0-9_-]+(?:\.[A-Za-z0-9]{1,8})?", parsed.path)):
            return ""
    except ValueError:
        return ""
    return value


def _safe_media_preview(value: Any) -> str:
    return safe_thumbnail_url(value) or (value if inline_thumbnail_bytes(value) else "")


def _media_mask(media: Any) -> int:
    mask = 0
    for item in media if isinstance(media, list) else []:
        if not isinstance(item, dict):
            continue
        kind = str(item.get("type") or "other").lower()
        if kind in {"animation", "video_note"}:
            kind = "video"
        mask |= MEDIA_TYPE_BITS.get(kind, MEDIA_TYPE_BITS["other"])
    return mask


def _ocr_inputs(content_version: str, media: Any) -> tuple[str, list[str]]:
    urls = []
    for item in media if isinstance(media, list) else []:
        if isinstance(item, dict) and item.get("type") in PREVIEW_MEDIA_TYPES:
            url = _safe_media_preview(item.get("preview_url"))
            if url and url not in urls:
                urls.append(url)
    version = sha256(_json([content_version, urls]).encode("utf-8")).hexdigest()
    return version, urls


def _reset_ocr(connection, message_id: str, content_version: str, media: Any) -> None:
    version, urls = _ocr_inputs(content_version, media)
    connection.execute("""UPDATE telegram_messages SET ocr_status=?,ocr_text='',ocr_input_version=?,
        ocr_content_version='',ocr_error='',ocr_images_processed=0,ocr_images_total=?,
        ocr_started_at='',ocr_updated_at=? WHERE id=?""",
        ("pending" if urls else "unavailable", version, len(urls), _now(), message_id))
    connection.execute("""DELETE FROM telegram_message_translations WHERE message_id=?
        AND target_language IN ('ocr:zh-CN','ocr:en')""", (message_id,))


def _schema(connection) -> None:
    key = tuple(getattr(connection, "cache_identity", ("connection", id(connection))))
    if key in _schema_ready:
        return
    with _schema_lock:
        if key in _schema_ready:
            return
        if getattr(connection, "backend_name", "") == "postgresql":
            connection.execute("SELECT pg_advisory_xact_lock(hashtext(current_schema()), hashtext('telegram_monitoring_schema'))")
        connection.execute("""CREATE TABLE IF NOT EXISTS telegram_sources (
            id TEXT PRIMARY KEY, username TEXT NOT NULL UNIQUE, title TEXT NOT NULL,
            enabled INTEGER NOT NULL, mode TEXT NOT NULL, interval_minutes INTEGER NOT NULL,
            max_messages INTEGER NOT NULL, include_terms_json TEXT NOT NULL, exclude_terms_json TEXT NOT NULL,
            last_message_id BIGINT NOT NULL DEFAULT 0, next_scan_at TEXT NOT NULL,
            last_scan_at TEXT NOT NULL DEFAULT '', last_status TEXT NOT NULL DEFAULT '',
            last_error TEXT NOT NULL DEFAULT '', lease_owner TEXT NOT NULL DEFAULT '',
            lease_until TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
            channel_status TEXT NOT NULL DEFAULT '', channel_checked_at TEXT NOT NULL DEFAULT '',
            avatar_url TEXT NOT NULL DEFAULT '', avatar_revision TEXT NOT NULL DEFAULT ''
        )""")
        source_columns = {column[0] for column in connection.execute("SELECT * FROM telegram_sources LIMIT 0").description}
        for column in ("channel_status", "channel_checked_at", "avatar_url", "avatar_revision"):
            if column not in source_columns:
                connection.execute(f"ALTER TABLE telegram_sources ADD COLUMN {column} TEXT NOT NULL DEFAULT ''")
        if "channel_status" not in source_columns:
            connection.executemany("""UPDATE telegram_sources SET
                channel_status=CASE WHEN mode='public_preview' AND last_status='restricted' THEN 'web_restricted'
                    WHEN mode='public_preview' AND last_status='unavailable' THEN 'web_unavailable' ELSE ? END,
                channel_checked_at=last_scan_at
                WHERE last_status=? AND last_scan_at<>''""",
                                   [(result, status) for status, result in CHANNEL_STATUS_FROM_RUN.items()])
        connection.execute("""CREATE TABLE IF NOT EXISTS telegram_messages (
            id TEXT PRIMARY KEY, source_id TEXT NOT NULL, message_id BIGINT NOT NULL,
            published_at TEXT NOT NULL, edited_at TEXT NOT NULL, first_seen_at TEXT NOT NULL,
            last_seen_at TEXT NOT NULL, text TEXT NOT NULL, sender TEXT NOT NULL,
            source_title TEXT NOT NULL, source_username TEXT NOT NULL, url TEXT NOT NULL,
            media_json TEXT NOT NULL, value_level TEXT NOT NULL, event_type TEXT NOT NULL,
            matched_terms_json TEXT NOT NULL, review_status TEXT NOT NULL DEFAULT 'pending',
            review_note TEXT NOT NULL DEFAULT '', reviewer TEXT NOT NULL DEFAULT '',
            reviewed_at TEXT NOT NULL DEFAULT '', content_hash TEXT NOT NULL,
            content_fingerprint TEXT NOT NULL, forward_origin_json TEXT NOT NULL,
            public_counters_json TEXT NOT NULL, in_scope INTEGER NOT NULL DEFAULT 1,
            media_types_mask INTEGER NOT NULL DEFAULT -1, album_id TEXT NOT NULL DEFAULT '',
            UNIQUE(source_id, message_id)
        )""")
        columns = {column[0] for column in connection.execute("SELECT * FROM telegram_messages LIMIT 0").description}
        if "media_types_mask" not in columns:
            connection.execute("ALTER TABLE telegram_messages ADD COLUMN media_types_mask INTEGER NOT NULL DEFAULT -1")
        if "album_id" not in columns:
            connection.execute("ALTER TABLE telegram_messages ADD COLUMN album_id TEXT NOT NULL DEFAULT ''")
        for column, definition in _OCR_COLUMNS.items():
            if column not in columns:
                connection.execute(f"ALTER TABLE telegram_messages ADD COLUMN {column} {definition}")
        connection.execute("""CREATE TABLE IF NOT EXISTS telegram_scan_runs (
            id TEXT PRIMARY KEY, source_id TEXT NOT NULL, source_username TEXT NOT NULL,
            source_title TEXT NOT NULL, status TEXT NOT NULL, stats_json TEXT NOT NULL,
            error TEXT NOT NULL DEFAULT '', started_at TEXT NOT NULL, finished_at TEXT NOT NULL DEFAULT ''
        )""")
        connection.execute("""CREATE TABLE IF NOT EXISTS telegram_message_reviews (
            id TEXT PRIMARY KEY, message_id TEXT NOT NULL, status TEXT NOT NULL,
            note TEXT NOT NULL, reviewer TEXT NOT NULL, content_fingerprint TEXT NOT NULL,
            created_at TEXT NOT NULL,event_kind TEXT NOT NULL DEFAULT 'review'
        )""")
        review_columns = {column[0] for column in connection.execute("SELECT * FROM telegram_message_reviews LIMIT 0").description}
        if "event_kind" not in review_columns:
            connection.execute("ALTER TABLE telegram_message_reviews ADD COLUMN event_kind TEXT NOT NULL DEFAULT 'review'")
        connection.execute("""CREATE TABLE IF NOT EXISTS telegram_message_translations (
            message_id TEXT NOT NULL, target_language TEXT NOT NULL, content_version TEXT NOT NULL,
            text TEXT NOT NULL, source_language TEXT NOT NULL, provider TEXT NOT NULL,
            updated_at TEXT NOT NULL, PRIMARY KEY(message_id, target_language)
        )""")
        connection.execute("""CREATE TABLE IF NOT EXISTS telegram_volcengine_usage (
            month TEXT PRIMARY KEY, characters INTEGER NOT NULL
        )""")
        for name, table, columns in (
            ("source_time", "telegram_messages", "source_id, message_id"),
            ("album", "telegram_messages", "source_id, album_id, message_id"),
            ("published", "telegram_messages", "in_scope, published_at, id"),
            ("content", "telegram_messages", "content_hash, in_scope"),
            ("review", "telegram_messages", "in_scope, review_status"),
            ("runs", "telegram_scan_runs", "source_id, started_at"),
            ("reviews", "telegram_message_reviews", "message_id, created_at"),
            ("due", "telegram_sources", "enabled, next_scan_at"),
            ("media_types", "telegram_messages", "media_types_mask, id"),
            ("ocr_pending", "telegram_messages", "in_scope, ocr_status, ocr_updated_at"),
            ("ocr_version", "telegram_messages", "ocr_input_version"),
        ):
            connection.execute(f"CREATE INDEX IF NOT EXISTS idx_telegram_{name} ON {table}({columns})")
        while True:
            rows = connection.execute("""SELECT id,media_json FROM telegram_messages
                WHERE media_types_mask=-1 ORDER BY id LIMIT 256""").fetchall()
            if not rows:
                break
            updates = []
            for row in rows:
                try:
                    media = json.loads(row["media_json"])
                except (ValueError, TypeError):
                    media = []
                updates.append((_media_mask(media), row["id"]))
            connection.executemany("UPDATE telegram_messages SET media_types_mask=? WHERE id=? AND media_types_mask=-1", updates)
        while True:
            rows = connection.execute("""SELECT id,content_fingerprint,media_json FROM telegram_messages
                WHERE ocr_input_version='' ORDER BY id LIMIT 256""").fetchall()
            if not rows:
                break
            for row in rows:
                try:
                    media = json.loads(row["media_json"])
                except (ValueError, TypeError):
                    media = []
                _reset_ocr(connection, row["id"], row["content_fingerprint"], media)
        connection.commit()
        _schema_ready.add(key)


def _source_payload(row, *, for_collection: bool = False) -> dict:
    item = dict(row)
    item.pop("lease_owner", None)
    item.pop("lease_until", None)
    if not for_collection:
        item.pop("avatar_revision", None)
    item["enabled"] = bool(item["enabled"])
    for key in ("include_terms", "exclude_terms"):
        item[key] = json.loads(item.pop(f"{key}_json"))
    return item


def _terms(value: Any) -> list[str]:
    if not isinstance(value, list):
        raise ValueError("关键词必须是列表")
    terms = list(dict.fromkeys(str(term).strip() for term in value if str(term).strip()))
    if len(terms) > 50 or any(len(term) > 100 for term in terms):
        raise ValueError("最多设置 50 个关键词，每个不超过 100 字符")
    return terms


def save_source(payload: dict, source_id: str | None = None) -> dict:
    with get_db_connection() as connection:
        _schema(connection)
        previous = connection.execute("SELECT * FROM telegram_sources WHERE id=?", (source_id,)).fetchone() if source_id else None
        if source_id and previous is None:
            raise NotFoundError("来源不存在")
        old = _source_payload(previous) if previous else {}
        data = {**old, **payload}
        username = normalize_source_username(data.get("username") or data.get("url"))
        if old and username != old["username"]:
            raise ValueError("修改公开用户名需新建来源，原历史消息将保留")
        duplicate = connection.execute("SELECT id FROM telegram_sources WHERE username=?", (username,)).fetchone()
        if duplicate and duplicate["id"] != source_id:
            raise ValueError("该公开来源已存在")
        mode = data.get("mode", "public_preview")
        interval = int(data.get("interval_minutes", 30))
        maximum = int(data.get("max_messages", 100))
        if mode not in SOURCE_MODES or not 5 <= interval <= 10080 or not 1 <= maximum <= 500:
            raise ValueError("采集模式无效，间隔需为 5-10080 分钟，每次消息数需为 1-500")
        enabled = bool(data.get("enabled", True))
        title = redact_text(data.get("title") or username, 120).strip()
        include = _terms(data.get("include_terms", []))
        exclude = _terms(data.get("exclude_terms", []))
        now = _now()
        selected_id = source_id
        if not selected_id:
            historical = connection.execute("""SELECT source_id FROM telegram_messages WHERE source_username=?
                UNION SELECT source_id FROM telegram_scan_runs WHERE source_username=?
                ORDER BY source_id LIMIT 1""", (username, username)).fetchone()
            selected_id = historical["source_id"] if historical else uuid.uuid4().hex
        next_scan = now if not old or (enabled and not old["enabled"]) else old["next_scan_at"]
        if old.get("last_status") == "rate_limited" and old["next_scan_at"] > now:
            next_scan = old["next_scan_at"]
        values = (username, title, int(enabled), mode, interval, maximum, _json(include), _json(exclude), next_scan, now)
        if previous:
            connection.execute("""UPDATE telegram_sources SET username=?,title=?,enabled=?,mode=?,
                interval_minutes=?,max_messages=?,include_terms_json=?,exclude_terms_json=?,next_scan_at=?,
                updated_at=? WHERE id=?""", (*values, selected_id))
            if mode != old["mode"]:
                connection.execute("""UPDATE telegram_sources SET channel_status='',channel_checked_at=''
                    WHERE id=?""", (selected_id,))
        else:
            inserted = connection.execute("""INSERT INTO telegram_sources
                (username,title,enabled,mode,interval_minutes,max_messages,include_terms_json,exclude_terms_json,
                 next_scan_at,updated_at,id,created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
                 ON CONFLICT(username) DO NOTHING""", (*values, selected_id, now))
            if inserted.rowcount != 1:
                raise ValueError("该公开来源已存在")
        row = connection.execute("SELECT * FROM telegram_sources WHERE id=?", (selected_id,)).fetchone()
        connection.commit()
    return _source_payload(row)


def list_sources() -> list[dict]:
    with get_db_connection() as connection:
        _schema(connection)
        rows = connection.execute("SELECT * FROM telegram_sources ORDER BY created_at DESC,id").fetchall()
    return [_source_payload(row) for row in rows]


def get_source(source_id: str) -> dict | None:
    with get_db_connection() as connection:
        _schema(connection)
        row = connection.execute("SELECT * FROM telegram_sources WHERE id=?", (source_id,)).fetchone()
    return _source_payload(row, for_collection=True) if row else None


def delete_source(source_id: str) -> bool:
    with get_db_connection() as connection:
        _schema(connection)
        deleted = connection.execute("""DELETE FROM telegram_sources WHERE id=?
            AND (lease_until='' OR lease_until<=?)""", (source_id, _now()))
        if deleted.rowcount != 1:
            if connection.execute("SELECT id FROM telegram_sources WHERE id=?", (source_id,)).fetchone():
                raise ScanBusyError("来源正在采集，请待任务结束后删除")
            raise NotFoundError("来源不存在")
        connection.execute("""UPDATE telegram_scan_runs SET status='cancelled',error=?,finished_at=?
            WHERE source_id=? AND status='running'""", ("来源配置已移除", _now(), source_id))
        connection.commit()
    return True


def due_source_ids() -> list[str]:
    now = _now()
    with get_db_connection() as connection:
        _schema(connection)
        rows = connection.execute("""SELECT id FROM telegram_sources WHERE enabled=1
            AND next_scan_at<=? AND (lease_until='' OR lease_until<=?) ORDER BY next_scan_at,id""", (now, now)).fetchall()
    return [row["id"] for row in rows]


def start_run(source_id: str, *, force: bool = False, lease_seconds: int = 900,
              history: dict | None = None) -> tuple[str, dict]:
    if not 30 <= lease_seconds <= 3600:
        raise ValueError("租约时长需为 30-3600 秒")
    now, run_id = _now(), uuid.uuid4().hex
    with get_db_connection() as connection:
        _schema(connection)
        source = connection.execute("SELECT * FROM telegram_sources WHERE id=?", (source_id,)).fetchone()
        if source is None:
            raise NotFoundError("来源不存在")
        if history and source["mode"] != "telegram":
            raise ValueError("历史补采需要账号模式来源。")
        condition = "" if force else " AND next_scan_at<=?"
        parameters = (_later(lease_seconds), run_id, source_id, now, now) + (() if force else (now,))
        claimed = connection.execute("""UPDATE telegram_sources SET lease_until=?,lease_owner=?
            WHERE id=? AND enabled=1 AND (lease_until='' OR lease_until<=?)
            AND (last_status<>'rate_limited' OR next_scan_at<=?)""" + condition, parameters)
        if claimed.rowcount != 1:
            raise ScanBusyError("来源已停用、尚未到采集时间或已有采集任务")
        connection.execute("""UPDATE telegram_scan_runs SET status='failed',error=?,finished_at=?
            WHERE source_id=? AND status='running'""", ("采集租约已过期", now, source_id))
        started_at = datetime.now(timezone.utc).isoformat(timespec="microseconds")
        connection.execute("""INSERT INTO telegram_scan_runs
            (id,source_id,source_username,source_title,status,stats_json,started_at) VALUES (?,?,?,?,?,?,?)""",
            (run_id, source_id, source["username"], source["title"], "running", _json(history or {}), started_at))
        connection.commit()
    claimed_source = _source_payload(source)
    if history:
        claimed_source["history"] = history
    return run_id, claimed_source


def renew_lease(source_id: str, run_id: str, *, lease_seconds: int = 900) -> None:
    if not 30 <= lease_seconds <= 3600:
        raise ValueError("租约时长需为 30-3600 秒")
    with get_db_connection() as connection:
        _schema(connection)
        result = connection.execute("""UPDATE telegram_sources SET lease_until=?
            WHERE id=? AND enabled=1 AND lease_owner=? AND lease_until>?""",
            (_later(lease_seconds), source_id, run_id, _now()))
        if result.rowcount != 1:
            raise ScanBusyError("采集租约失效或来源已停用")
        connection.commit()


def finish_run(source_id: str, run_id: str, *, status: str, stats: dict | None = None,
               error: str = "", last_message_id: int | None = None,
               retry_after_seconds: int | None = None, history: dict | None = None,
               channel_status: str = "", checked_mode: str = "",
               avatar_url: str | None = None, avatar_revision: str = "") -> dict:
    if status not in RUN_STATUSES:
        raise ValueError("扫描状态无效")
    now = _now()
    details = {**(stats or {}), **(history or {})}
    safe_stats = {str(key)[:60]: redact_text(value, 300) if isinstance(value, str) else value
                  for key, value in details.items()
                  if isinstance(value, (str, int, float, bool)) or value is None}
    safe_error = redact_text(error, 500)
    channel_status = channel_status or CHANNEL_STATUS_FROM_RUN.get(status, "")
    if avatar_url and not _safe_media_preview(avatar_url):
        avatar_url = None
    with get_db_connection() as connection:
        _schema(connection)
        source = connection.execute("SELECT * FROM telegram_sources WHERE id=?", (source_id,)).fetchone()
        if source is None or source["lease_owner"] != run_id or source["lease_until"] <= now:
            raise ScanBusyError("采集租约已失效，不能完成该任务")
        delay = int(retry_after_seconds) if retry_after_seconds is not None else int(source["interval_minutes"]) * 60
        delay = max(5, delay)
        cursor = int(source["last_message_id"])
        next_scan_at = _later(delay)
        if history:
            next_scan_at = (max(source["next_scan_at"], next_scan_at) if status == "rate_limited"
                            else source["next_scan_at"])
        else:
            cursor = max(cursor, max(0, int(last_message_id or 0)))
        updated = connection.execute("""UPDATE telegram_sources SET lease_owner='',lease_until='',
            last_scan_at=?,last_status=?,last_error=?,last_message_id=?,next_scan_at=?
            WHERE id=? AND lease_owner=? AND lease_until>?""",
            (now, status, safe_error, cursor, next_scan_at, source_id, run_id, now))
        if updated.rowcount != 1:
            raise ScanBusyError("采集租约已失效")
        mode = checked_mode or source["mode"]
        if channel_status:
            connection.execute("""UPDATE telegram_sources SET channel_status=?,channel_checked_at=?
                WHERE id=? AND mode=?""", (channel_status, now, source_id, mode))
        if avatar_url is not None:
            connection.execute("""UPDATE telegram_sources SET avatar_url=?,avatar_revision=?
                WHERE id=? AND mode=?""", (avatar_url, avatar_revision, source_id, mode))
        finished_at = datetime.now(timezone.utc).isoformat(timespec="microseconds")
        connection.execute("""UPDATE telegram_scan_runs SET status=?,stats_json=?,error=?,finished_at=?
            WHERE id=? AND source_id=?""", (status, _json(safe_stats), safe_error, finished_at, run_id, source_id))
        row = connection.execute("SELECT * FROM telegram_scan_runs WHERE id=?", (run_id,)).fetchone()
        connection.commit()
    return _run_payload(row)


def _run_payload(row) -> dict:
    item = dict(row)
    item["stats"] = json.loads(item.pop("stats_json"))
    return item


def list_runs(source_id: str | None = None, limit: int = 30) -> list[dict]:
    if not 1 <= int(limit) <= 100:
        raise ValueError("扫描记录条数需为 1-100")
    with get_db_connection() as connection:
        _schema(connection)
        condition = " WHERE source_id=?" if source_id else ""
        rows = connection.execute("SELECT * FROM telegram_scan_runs" + condition +
            " ORDER BY started_at DESC,id DESC LIMIT ?", ((source_id,) if source_id else ()) + (int(limit),)).fetchall()
    return [_run_payload(row) for row in rows]


def _timestamp(value: Any) -> str:
    if not value:
        return ""
    parsed = value if isinstance(value, datetime) else datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc).isoformat(timespec="seconds")


def _media(value: Any) -> list[dict]:
    rows = []
    if not isinstance(value, list):
        return rows
    for item in value[:20]:
        if not isinstance(item, dict):
            continue
        kind = str(item.get("type") or "document").lower()
        if kind not in {"photo", "video", "audio", "document", "sticker", "animation", "voice", "video_note", "poll", "web_preview", "other"}:
            kind = "other"
        row = {"type": kind}
        if kind in PREVIEW_MEDIA_TYPES:
            preview_url = _safe_media_preview(item.get("preview_url"))
            if preview_url:
                row["preview_url"] = preview_url
        for field, limit in (("mime_type", 100), ("file_name", 240)):
            if item.get(field):
                row[field] = redact_text(item[field], limit)
        size = item.get("size")
        if isinstance(size, int) and not isinstance(size, bool) and 0 <= size < 2**63:
            row["size"] = size
        rows.append(row)
    return rows


def _forward(value: Any) -> dict:
    if not isinstance(value, dict) or not value.get("source_username"):
        return {}
    try:
        username = normalize_source_username(value["source_username"])
    except ValueError:
        return {}
    result = {"source_username": username, "source_title": redact_text(value.get("source_title"), 120)}
    try:
        message_id = int(value.get("message_id") or 0)
    except (ValueError, TypeError):
        message_id = 0
    if 0 < message_id < 2**63:
        result.update(message_id=message_id, public_url=f"https://t.me/{username}/{message_id}")
    return result


def _classify(text: str, include_terms: list[str]) -> tuple[str, str, list[str]]:
    lowered = text.casefold()
    terms = [term for term in include_terms if term.casefold() in lowered]
    groups = (
        ("data_leak", ("data leak", "data breach", "database", "credential", "数据库", "泄露", "凭据", "出售数据")),
        ("vulnerability", ("cve-", "vulnerability", "0day", "zero-day", "漏洞", "poc")),
        ("attack", ("ransomware", "ddos", "phishing", "攻击", "勒索", "入侵", "钓鱼")),
    )
    event_type = "other"
    for kind, words in groups:
        matches = [word for word in words if word in lowered]
        if matches and event_type == "other":
            event_type = kind
        terms.extend(matches)
    high = any(word in lowered for word in ("credential", "password", "凭据", "勒索", "ransomware", "0day", "zero-day"))
    level = "high" if high and event_type != "other" else "medium" if event_type != "other" or terms else "low"
    return level, event_type, list(dict.fromkeys(redact_text(term, 100) for term in terms))[:60]


def _content_hash(text: str) -> str:
    normalized = " ".join(text.casefold().split())
    significant = "".join(char for char in normalized if char.isalnum())
    if len(significant) < 40 or len(set(significant)) < 12:
        return ""
    return sha256(normalized.encode("utf-8")).hexdigest()


def message_in_scope(text: str, source: dict) -> bool:
    lowered = text.casefold()
    include = source.get("include_terms") or []
    exclude = source.get("exclude_terms") or []
    return (not include or any(term.casefold() in lowered for term in include)) and not any(
        term.casefold() in lowered for term in exclude
    )


def _album_id(value: Any) -> str:
    return str(value) if type(value) is int and value and -(2**63) <= value < 2**63 else ""


def album_captions(messages: list[dict]) -> dict[int, str]:
    captions: dict[int, list[str]] = {}
    for item in messages:
        if isinstance(item, dict) and _album_id(item.get("album_id")) and item.get("text"):
            captions.setdefault(item["album_id"], []).append(str(item["text"]))
    return {album: "\n".join(texts) for album, texts in captions.items()}


def upsert_messages(source_id: str, messages: list[dict], *, run_id: str) -> dict:
    if not isinstance(messages, list) or len(messages) > 500 + 2 * (ALBUM_MAX_ITEMS - 1):
        raise ValueError("采集批次超出上限")
    captions = album_captions(messages)
    stats = dict(received=len(messages), inserted=0, updated=0, unchanged=0, filtered=0, invalid=0, last_message_id=0)
    now = _now()
    with get_db_connection() as connection:
        _schema(connection)
        # Lock the source row for this transaction before checking or writing any message.
        owned = connection.execute("""UPDATE telegram_sources SET lease_until=lease_until
            WHERE id=? AND enabled=1 AND lease_owner=? AND lease_until>?""", (source_id, run_id, now))
        if owned.rowcount != 1:
            raise ScanBusyError("采集租约失效或来源已停用")
        source = _source_payload(connection.execute("SELECT * FROM telegram_sources WHERE id=?", (source_id,)).fetchone())
        for raw in messages:
            try:
                message_id = int(raw["message_id"])
                if isinstance(raw["message_id"], bool) or not 0 < message_id < 2**63:
                    raise ValueError("invalid message id")
                published = _timestamp(raw.get("published_at"))
                edited = _timestamp(raw.get("edited_at"))
                raw_text = str(raw.get("text") or "")
                if len(raw_text) > 200000:
                    raise ValueError("message too large")
            except (KeyError, ValueError, TypeError, OverflowError):
                stats["invalid"] += 1
                continue
            stats["last_message_id"] = max(stats["last_message_id"], message_id)
            selected_id = f"{source_id}:{message_id}"
            existing = connection.execute("SELECT * FROM telegram_messages WHERE id=?", (selected_id,)).fetchone()
            album = _album_id(raw.get("album_id"))
            in_scope = message_in_scope(captions.get(raw["album_id"], raw_text) if album else raw_text, source)
            if not in_scope:
                stats["filtered"] += 1
                if not existing:
                    continue
            media = _media(raw.get("media"))
            forward = _forward(raw.get("forward_origin") or raw.get("forward"))
            raw_counters = raw.get("public_counters") if isinstance(raw.get("public_counters"), dict) else {}
            counters = {key: value for key, value in raw_counters.items()
                        if key in {"views", "forwards", "replies"} and isinstance(value, int)
                        and not isinstance(value, bool) and 0 <= value < 2**63}
            sender = str(raw.get("sender") or raw.get("sender_name") or "")
            sender_username = str(raw.get("sender_username") or "").lstrip("@")
            if _USERNAME.fullmatch(sender_username):
                sender = "@" + sender_username.lower()
            sender = redact_text(sender, 120)
            level, event_type, matched = _classify(raw_text, source["include_terms"])
            stable_media = [{key: value for key, value in item.items() if key != "preview_url"} for item in media]
            fingerprint = sha256(_json([raw_text, stable_media, sender, forward, published, edited]).encode("utf-8")).hexdigest()
            changed = bool(existing and existing["content_fingerprint"] != fingerprint)
            if existing and not changed and source["mode"] == "telegram" and media:
                for item, previous in zip(media, json.loads(existing["media_json"])):
                    before, current = previous.get("preview_url"), item.get("preview_url")
                    if before and before != current and (not current or inline_thumbnail_bytes(current)):
                        if inline_thumbnail_area(before) > inline_thumbnail_area(current):
                            item["preview_url"] = before
            values = (
                published, edited, now, redact_text(raw_text), sender, source["title"], source["username"],
                f"https://t.me/{source['username']}/{message_id}", _json(media), level, event_type, _json(matched),
                _content_hash(raw_text), fingerprint, _json(forward), _json(counters), int(in_scope), _media_mask(media), album,
            )
            if existing:
                connection.execute("""UPDATE telegram_messages SET published_at=?,edited_at=?,last_seen_at=?,
                    text=?,sender=?,source_title=?,source_username=?,url=?,media_json=?,value_level=?,event_type=?,
                    matched_terms_json=?,content_hash=?,content_fingerprint=?,forward_origin_json=?,
                    public_counters_json=?,in_scope=?,media_types_mask=?,album_id=? WHERE id=?""", (*values, selected_id))
                if changed:
                    connection.execute("DELETE FROM telegram_message_translations WHERE message_id=?", (selected_id,))
                    connection.execute("""UPDATE telegram_messages SET review_status='pending',review_note='',
                        reviewer='',reviewed_at='' WHERE id=?""", (selected_id,))
                    connection.execute("""INSERT INTO telegram_message_reviews
                        (id,message_id,status,note,reviewer,content_fingerprint,created_at,event_kind)
                        VALUES (?,?,?,?,?,?,?,?)""",
                        (uuid.uuid4().hex, selected_id, "pending", "来源消息内容发生变更，需重新复核", "system", fingerprint, now, "changed"))
                stats["updated" if changed else "unchanged"] += 1
            else:
                connection.execute("""INSERT INTO telegram_messages
                    (published_at,edited_at,last_seen_at,text,sender,source_title,source_username,url,media_json,
                     value_level,event_type,matched_terms_json,content_hash,content_fingerprint,forward_origin_json,
                     public_counters_json,in_scope,media_types_mask,album_id,id,source_id,message_id,first_seen_at)
                    VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (*values, selected_id, source_id, message_id, now))
                stats["inserted"] += 1
            ocr_input_version, _ = _ocr_inputs(fingerprint, media)
            if not existing or existing["ocr_input_version"] != ocr_input_version:
                _reset_ocr(connection, selected_id, fingerprint, media)
        connection.commit()
    return stats


_MESSAGE_SELECT = """SELECT m.*, CASE WHEN m.content_hash='' THEN 1 ELSE
    (SELECT COUNT(*) FROM telegram_messages same WHERE same.content_hash=m.content_hash AND same.in_scope=1)
    END AS observed_count FROM telegram_messages m"""
_POST_KEY = "CASE WHEN m.album_id='' THEN m.id ELSE m.source_id || ':album:' || m.album_id END"


def _ranked_posts(where: str) -> str:
    return f"""WITH ranked_posts AS (
        SELECT m.id, ROW_NUMBER() OVER (PARTITION BY {_POST_KEY}
            ORDER BY CASE WHEN m.text='' THEN 1 ELSE 0 END,m.message_id) AS position
        FROM telegram_messages m {where}
    ) {_MESSAGE_SELECT} JOIN ranked_posts p ON p.id=m.id AND p.position=1"""


def _attach_album_media(connection, items: list[dict]) -> None:
    albums = {(item["source_id"], item["album_id"]): [] for item in items
              if item.get("album_id") and "album_media" not in item}
    if not albums:
        return
    slots = ",".join("(CAST(? AS TEXT),CAST(? AS TEXT))" for _ in albums)
    rows = connection.execute(f"""SELECT source_id,album_id,media_json FROM telegram_messages
        WHERE in_scope=1 AND (source_id,album_id) IN (VALUES {slots})
        ORDER BY source_id,album_id,message_id""", tuple(part for key in albums for part in key)).fetchall()
    for row in rows:
        albums[(row["source_id"], row["album_id"])].extend(json.loads(row["media_json"]))
    for item in items:
        key = (item["source_id"], item["album_id"])
        if albums.get(key):
            item["album_media"] = albums[key]


def _message_payload(row) -> dict:
    item = dict(row)
    for key in ("media", "matched_terms", "forward_origin", "public_counters"):
        item[key] = json.loads(item.pop(f"{key}_json"))
    mask = int(item.pop("media_types_mask"))
    item["media_types"] = [kind for kind, bit in MEDIA_TYPE_BITS.items() if mask & bit]
    item["content_version"] = item.pop("content_fingerprint")
    item["ocr"] = {key: item.pop(f"ocr_{key}") for key in
                   ("status", "text", "content_version", "error", "images_processed", "images_total")}
    for key in ("ocr_input_version", "ocr_started_at", "ocr_updated_at"):
        item.pop(key, None)
    item["in_scope"] = bool(item["in_scope"])
    item["classification_method"] = "rules"
    item["countries"] = countries_for_message(item["text"], item["ocr"]["text"] if item["ocr"]["status"] == "done" else '')
    return item


def get_message(message_id: str) -> dict | None:
    with get_db_connection() as connection:
        _schema(connection)
        row = connection.execute(_MESSAGE_SELECT + " WHERE m.id=?", (message_id,)).fetchone()
        if row is None:
            return None
        reviews = connection.execute("""SELECT status,note,reviewer,created_at FROM telegram_message_reviews
            WHERE message_id=? ORDER BY created_at DESC,id DESC LIMIT 30""", (message_id,)).fetchall()
        item = _message_payload(row)
        _attach_album_media(connection, [item])
    item["reviews"] = [dict(review) for review in reviews]
    return item


def get_translation_cache(message_id: str, content_version: str, target_language: str) -> dict | None:
    version_column = "ocr_content_version" if target_language.startswith("ocr:") else "content_fingerprint"
    ocr_condition = " AND m.ocr_status='done'" if target_language.startswith("ocr:") else ""
    with get_db_connection() as connection:
        _schema(connection)
        row = connection.execute(f"""SELECT t.* FROM telegram_message_translations t
            JOIN telegram_messages m ON m.id=t.message_id AND m.{version_column}=t.content_version
            WHERE t.message_id=? AND t.content_version=? AND t.target_language=?""" + ocr_condition,
            (message_id, content_version, target_language)).fetchone()
    return dict(row) if row else None


def reserve_volcengine_characters(characters: int, limit: int) -> bool:
    if not 0 < characters <= limit:
        return False
    month = datetime.now(timezone(timedelta(hours=8))).strftime("%Y-%m")
    with get_db_connection() as connection:
        _schema(connection)
        result = connection.execute("""INSERT INTO telegram_volcengine_usage(month,characters) VALUES (?,?)
            ON CONFLICT(month) DO UPDATE SET characters=telegram_volcengine_usage.characters+excluded.characters
            WHERE telegram_volcengine_usage.characters+excluded.characters<=?""", (month, characters, limit))
        accepted = result.rowcount == 1
        connection.commit()
        return accepted


def save_translation_cache(message_id: str, content_version: str, target_language: str,
                           text: str, source_language: str, provider: str) -> None:
    if target_language not in {"zh-CN", "en", "ocr:zh-CN", "ocr:en"} or not text.strip() or len(text) > 80000:
        raise ValueError("翻译缓存内容无效")
    version_column = "ocr_content_version" if target_language.startswith("ocr:") else "content_fingerprint"
    ocr_condition = " AND ocr_status='done'" if target_language.startswith("ocr:") else ""
    with get_db_connection() as connection:
        _schema(connection)
        locked = connection.execute(f"""UPDATE telegram_messages SET {version_column}={version_column}
            WHERE id=? AND {version_column}=?""" + ocr_condition, (message_id, content_version))
        if locked.rowcount != 1:
            if connection.execute("SELECT id FROM telegram_messages WHERE id=?", (message_id,)).fetchone():
                raise ScanBusyError("消息内容已变更，请刷新后重新翻译")
            raise NotFoundError("消息不存在")
        connection.execute("""INSERT INTO telegram_message_translations
            (message_id,target_language,content_version,text,source_language,provider,updated_at)
            VALUES (?,?,?,?,?,?,?) ON CONFLICT(message_id,target_language) DO UPDATE SET
            content_version=excluded.content_version,text=excluded.text,source_language=excluded.source_language,
            provider=excluded.provider,updated_at=excluded.updated_at""",
            (message_id, target_language, content_version, text, source_language, provider, _now()))
        connection.commit()


def _ocr_cutoff() -> str:
    return (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat(timespec="seconds")


def _ocr_job(row) -> dict:
    try:
        media = json.loads(row["media_json"])
    except (ValueError, TypeError):
        media = []
    _, urls = _ocr_inputs(row["content_fingerprint"], media)
    return {"id": row["id"], "input_version": row["ocr_input_version"],
            "preview_urls": urls, "status": row["ocr_status"], "images_total": len(urls)}


def get_ocr_job(message_id: str) -> dict | None:
    with get_db_connection() as connection:
        _schema(connection)
        row = connection.execute("SELECT * FROM telegram_messages WHERE id=? AND in_scope=1", (message_id,)).fetchone()
    return _ocr_job(row) if row else None


def list_pending_ocr(limit: int = 20) -> list[dict]:
    if not 1 <= int(limit) <= 100:
        raise ValueError("OCR 任务条数需为 1-100")
    with get_db_connection() as connection:
        _schema(connection)
        connection.execute("""UPDATE telegram_messages SET ocr_status='pending',ocr_started_at='',
            ocr_error=?,ocr_updated_at=? WHERE in_scope=1 AND ocr_status='processing' AND ocr_started_at<=?""",
            ("上次图片识别任务已超时，等待重新处理", _now(), _ocr_cutoff()))
        rows = connection.execute("""SELECT * FROM telegram_messages WHERE in_scope=1
            AND ocr_status='pending' AND ocr_images_total>0 ORDER BY ocr_updated_at,id LIMIT ?""", (int(limit),)).fetchall()
        connection.commit()
    return [_ocr_job(row) for row in rows]


def claim_ocr(message_id: str, input_version: str) -> bool:
    now = _now()
    with get_db_connection() as connection:
        _schema(connection)
        claimed = connection.execute("""UPDATE telegram_messages SET ocr_status='processing',
            ocr_started_at=?,ocr_updated_at=?,ocr_error='' WHERE id=? AND ocr_input_version=?
            AND in_scope=1 AND ocr_images_total>0
            AND (ocr_status='pending' OR (ocr_status='processing' AND ocr_started_at<=?))""",
            (now, now, message_id, input_version, _ocr_cutoff()))
        connection.commit()
    return claimed.rowcount == 1


def save_ocr_result(message_id: str, input_version: str, *, text: str, status: str,
                    error: str = "", images_processed: int = 0) -> bool:
    if status not in {"done", "no_text", "failed"}:
        raise ValueError("OCR 结果状态无效")
    clean = redact_text(text, 80001).strip() if status == "done" else ""
    if (status == "done" and not clean) or len(clean) > 80000:
        raise ValueError("OCR 成功结果必须包含不超过 80000 字符的文字")
    version = sha256(_json([input_version, clean]).encode("utf-8")).hexdigest() if clean else ""
    with get_db_connection() as connection:
        _schema(connection)
        row = connection.execute("""SELECT ocr_images_total FROM telegram_messages WHERE id=?
            AND ocr_input_version=? AND ocr_status='processing' AND in_scope=1""", (message_id, input_version)).fetchone()
        if row is None:
            return False
        processed = int(images_processed)
        if not 0 <= processed <= int(row["ocr_images_total"]):
            raise ValueError("OCR 已处理图片数量无效")
        if status in {"done", "no_text"} and processed != int(row["ocr_images_total"]):
            raise ValueError("未完成所有图片识别，不能标记为完成")
        updated = connection.execute("""UPDATE telegram_messages SET ocr_status=?,ocr_text=?,ocr_content_version=?,
            ocr_error=?,ocr_images_processed=?,ocr_started_at='',ocr_updated_at=?
            WHERE id=? AND ocr_input_version=? AND ocr_status='processing' AND ocr_started_at>? AND in_scope=1""",
            (status, clean, version, redact_text(error, 500), processed, _now(), message_id, input_version, _ocr_cutoff()))
        if updated.rowcount != 1:
            return False
        connection.execute("""DELETE FROM telegram_message_translations WHERE message_id=?
            AND target_language IN ('ocr:zh-CN','ocr:en')""", (message_id,))
        connection.commit()
    return True


def retry_ocr(message_id: str) -> dict:
    with get_db_connection() as connection:
        _schema(connection)
        row = connection.execute("SELECT * FROM telegram_messages WHERE id=? AND in_scope=1", (message_id,)).fetchone()
        if row is None:
            raise NotFoundError("消息不存在或已不在监测范围")
        if not _ocr_job(row)["preview_urls"]:
            raise ValueError("该消息没有可识别的安全图片预览")
        if row["ocr_status"] == "processing" and row["ocr_started_at"] > _ocr_cutoff():
            raise ScanBusyError("图片文字正在识别，请稍后查看")
        if row["ocr_status"] != "pending":
            reset = connection.execute("""UPDATE telegram_messages SET ocr_status='pending',ocr_text='',
                ocr_content_version='',ocr_error='',ocr_images_processed=0,ocr_started_at='',ocr_updated_at=?
                WHERE id=? AND ocr_input_version=? AND (ocr_status<>'processing' OR ocr_started_at<=?)""",
                (_now(), message_id, row["ocr_input_version"], _ocr_cutoff()))
            if reset.rowcount != 1:
                raise ScanBusyError("图片内容或识别状态已变更，请刷新后重试")
            connection.execute("""DELETE FROM telegram_message_translations WHERE message_id=?
                AND target_language IN ('ocr:zh-CN','ocr:en')""", (message_id,))
        connection.commit()
    return get_message(message_id) or {}


def _date_bound(value: str, *, end: bool = False) -> str:
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
        parsed = datetime.fromisoformat(value).replace(tzinfo=timezone(timedelta(hours=8)))
        if end:
            parsed += timedelta(days=1)
        return _timestamp(parsed)
    return _timestamp(value)


def _page(page: int, page_size: int) -> tuple[int, int]:
    page, page_size = int(page), int(page_size)
    if page < 1 or not 1 <= page_size <= 100:
        raise ValueError("页码需大于 0，每页条数需为 1-100")
    return page, page_size


def message_search_filter(query: str) -> tuple[list[str], list[str]]:
    conditions, params = [], []
    for term in query.lower().split():
        escaped = term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        conditions.append("""LOWER(m.text || ' ' || m.source_title || ' ' || m.source_username || ' ' || m.sender
            || ' ' || CASE WHEN m.ocr_status='done' THEN m.ocr_text ELSE '' END) LIKE ? ESCAPE '\\'""")
        params.append(f"%{escaped}%")
    return conditions, params


def search_messages(*, q: str = "", source_id: str = "", exclude_source_id: str = "",
                    sender: str = "", exclude_sender: str = "", date_from: str = "", date_to: str = "",
                    value_level: str = "", event_type: str = "", has_media: bool | None = None,
                    review_status: str = "", media_type: str = "", page: int = 1, page_size: int = 20) -> dict:
    page, page_size = _page(page, page_size)
    if len(q) > 300:
        raise ValueError("搜索词不能超过 300 字符")
    for value, valid in ((value_level, VALUE_LEVELS), (event_type, EVENT_TYPES), (review_status, REVIEW_STATUSES),
                         (media_type, MEDIA_TYPE_BITS)):
        if value and value not in valid:
            raise ValueError("筛选条件无效")
    conditions, params = ["m.in_scope=1"], []
    for field, value, operator in (
        ("source_id", source_id, "="), ("source_id", exclude_source_id, "<>"),
        ("sender", sender, "="), ("sender", exclude_sender, "<>"),
        ("value_level", value_level, "="), ("event_type", event_type, "="), ("review_status", review_status, "="),
    ):
        if value:
            conditions.append(f"m.{field}{operator}?")
            params.append(value)
    text_filters, text_params = message_search_filter(q)
    conditions.extend(text_filters)
    params.extend(text_params)
    if date_from:
        conditions.append("m.published_at>=?")
        params.append(_date_bound(date_from))
    if date_to:
        conditions.append("m.published_at<?" if re.fullmatch(r"\d{4}-\d{2}-\d{2}", date_to) else "m.published_at<=?")
        params.append(_date_bound(date_to, end=True))
    if date_from and date_to and _date_bound(date_from) > _date_bound(date_to, end=True):
        raise ValueError("开始时间不能晚于结束时间")
    if has_media is not None:
        conditions.append("m.media_types_mask>0" if has_media else "m.media_types_mask=0")
    if media_type:
        conditions.append(f"(m.media_types_mask & {MEDIA_TYPE_BITS[media_type]})<>0")
    where = " WHERE " + " AND ".join(conditions)
    with get_db_connection() as connection:
        _schema(connection)
        total = connection.execute(f"SELECT COUNT(DISTINCT {_POST_KEY}) FROM telegram_messages m" + where, params).fetchone()[0]
        rows = connection.execute(_ranked_posts(where) +
            " ORDER BY COALESCE(NULLIF(m.published_at,''),m.first_seen_at) DESC,m.id DESC LIMIT ? OFFSET ?",
            (*params, page_size, (page - 1) * page_size)).fetchall()
        facets = {}
        for key, column in (("sources", "source_id"), ("senders", "sender"), ("event_types", "event_type"),
                            ("value_levels", "value_level"), ("review_statuses", "review_status")):
            label = "MAX(m.source_title)" if key == "sources" else f"m.{column}"
            grouped = connection.execute(f"SELECT m.{column} AS value,{label} AS label,COUNT(DISTINCT {_POST_KEY}) AS count "
                "FROM telegram_messages m" + where + f" GROUP BY m.{column} ORDER BY count DESC,value LIMIT 100", params).fetchall()
            facets[key] = [dict(item) for item in grouped if item["value"]]
        sums = ",".join(f"COUNT(DISTINCT CASE WHEN (m.media_types_mask & {bit})<>0 THEN {_POST_KEY} END) AS {kind}"
                        for kind, bit in MEDIA_TYPE_BITS.items())
        media_counts = connection.execute(f"SELECT {sums} FROM telegram_messages m" + where, params).fetchone()
        facets["media_types"] = [{"value": kind, "label": kind, "count": media_counts[kind]}
                                 for kind in MEDIA_TYPE_BITS if media_counts[kind]]
        items = [_message_payload(row) for row in rows]
        _attach_album_media(connection, items)
    for item in items:
        body = " ".join(str(item.get(key) or "") for key in ("text", "source_title", "source_username", "sender")).lower()
        item["search_match"] = "ocr" if any(term not in body for term in q.lower().split()) else "message"
    return {"items": items, "total": total, "page": page, "page_size": page_size, "facets": facets}


def get_context(message_id: str, *, before: int = 10, after: int = 10) -> dict:
    before, after = int(before), int(after)
    if not 0 <= before <= 50 or not 0 <= after <= 50:
        raise ValueError("上下文前后消息数需为 0-50")
    message = get_message(message_id)
    if message is None:
        raise NotFoundError("消息不存在")
    with get_db_connection() as connection:
        _schema(connection)
        bounds = "WHERE m.source_id=? AND m.in_scope=1 AND (m.album_id='' OR m.album_id<>?) AND m.message_id"
        position = (message["source_id"], message["album_id"], message["message_id"])
        previous = connection.execute(_ranked_posts(bounds + "<?") + " ORDER BY m.message_id DESC LIMIT ?",
                                      (*position, before + 1)).fetchall()
        following = connection.execute(_ranked_posts(bounds + ">?") + " ORDER BY m.message_id LIMIT ?",
                                       (*position, after + 1)).fetchall()
        items = [_message_payload(row) for row in reversed(previous[:before])]
        items.extend([message, *(_message_payload(row) for row in following[:after])])
        _attach_album_media(connection, items)
    return {
        "message": message, "items": items,
        "has_before": len(previous) > before, "has_after": len(following) > after, "scope": "stored_messages",
    }


def get_propagation(message_id: str, *, page: int = 1, page_size: int = 50) -> dict:
    page, page_size = _page(page, page_size)
    message = get_message(message_id)
    if message is None:
        raise NotFoundError("消息不存在")
    condition = "m.content_hash=? AND m.in_scope=1" if message["content_hash"] else "m.id=?"
    value = message["content_hash"] or message_id
    with get_db_connection() as connection:
        _schema(connection)
        counts = connection.execute("SELECT COUNT(*) AS total,COUNT(DISTINCT m.source_username) AS sources "
            "FROM telegram_messages m WHERE " + condition, (value,)).fetchone()
        rows = connection.execute(_MESSAGE_SELECT + " WHERE " + condition +
            " ORDER BY m.first_seen_at,m.id LIMIT ? OFFSET ?", (value, page_size, (page - 1) * page_size)).fetchall()
    return {"items": [_message_payload(row) for row in rows], "total": counts["total"],
            "source_count": counts["sources"], "page": page, "page_size": page_size,
            "groupable": bool(message["content_hash"]), "scope": "observed_content"}


def review_message(message_id: str, status: str, note: str = "", reviewer: str = "",
                   *, expected_version: str = "") -> dict:
    if status not in REVIEW_STATUSES or len(note) > 2000:
        raise ValueError("复核状态无效或备注超过 2000 字符")
    note, reviewer, now = redact_text(note, 2000), redact_text(reviewer, 120), _now()
    with get_db_connection() as connection:
        _schema(connection)
        row = connection.execute("SELECT content_fingerprint FROM telegram_messages WHERE id=?", (message_id,)).fetchone()
        if row is None:
            raise NotFoundError("消息不存在")
        if expected_version and expected_version != row["content_fingerprint"]:
            raise ScanBusyError("消息内容已变更，请刷新后重新复核")
        updated = connection.execute("""UPDATE telegram_messages SET review_status=?,review_note=?,reviewer=?,
            reviewed_at=? WHERE id=? AND content_fingerprint=?""",
            (status, note, reviewer, now, message_id, row["content_fingerprint"]))
        if updated.rowcount != 1:
            raise ScanBusyError("消息内容已变更，请刷新后重新复核")
        connection.execute("""INSERT INTO telegram_message_reviews
            (id,message_id,status,note,reviewer,content_fingerprint,created_at) VALUES (?,?,?,?,?,?,?)""",
            (uuid.uuid4().hex, message_id, status, note, reviewer, row["content_fingerprint"], now))
        connection.commit()
    return get_message(message_id) or {}


def get_status() -> dict:
    with get_db_connection() as connection:
        _schema(connection)
        sources = connection.execute("SELECT COUNT(*) AS total,COALESCE(SUM(enabled),0) AS enabled FROM telegram_sources").fetchone()
        counts = connection.execute("""SELECT COUNT(*) AS total,
            COALESCE(SUM(CASE WHEN review_status='pending' THEN 1 ELSE 0 END),0) AS pending,
            COALESCE(SUM(CASE WHEN value_level='high' THEN 1 ELSE 0 END),0) AS high
            FROM telegram_messages WHERE in_scope=1""").fetchone()
        active = connection.execute("SELECT COUNT(*) FROM telegram_sources WHERE lease_owner<>'' AND lease_until>?", (_now(),)).fetchone()[0]
        last_scan = connection.execute("SELECT MAX(finished_at) FROM telegram_scan_runs").fetchone()[0] or ""
        ocr_rows = connection.execute("""SELECT ocr_status,COUNT(*) AS count FROM telegram_messages
            WHERE in_scope=1 GROUP BY ocr_status""").fetchall()
        ocr_counts = {status: 0 for status in OCR_STATUSES}
        ocr_counts.update({row["ocr_status"]: row["count"] for row in ocr_rows})
    return {"sources": sources["total"], "enabled_sources": sources["enabled"], "messages": counts["total"],
            "pending_review": counts["pending"], "high_value": counts["high"], "active_runs": active,
            "last_scan_at": last_scan, "coverage": "stored_public_messages", "ocr_counts": ocr_counts}


def _analysis_fields(message):
    return {"text": str(message.get("text") or ""),
            "ocr": str(message.get("ocr_text") or "") if message.get("ocr_status") == "done" else ""}


def _message_references(fields):
    references = {}
    pattern = re.compile(r"(?<![A-Za-z0-9_./-])(?:https?://)?t\.me/(?:s/)?([A-Za-z][A-Za-z0-9_]{4,31})/([1-9][0-9]{0,18})(?![A-Za-z0-9_/-])", re.I)
    for field, text in fields.items():
        for match in pattern.finditer(text):
            try:
                username = normalize_source_username(match[1])
            except ValueError:
                continue
            references[(username, int(match[2]))] = {"field": field,
                "url": f"https://t.me/{username}/{int(match[2])}",
                "excerpt": redact_text(text[max(0, match.start()-45):match.end()+70], 240)}
    return references


def message_analysis(message_id: str, *, include_profiles: bool = False, limit: int = 30) -> dict:
    if not 1 <= int(limit) <= 50:
        raise ValueError("关联消息条数需为 1-50")
    with get_db_connection() as connection:
        _schema(connection)
        row = connection.execute("SELECT * FROM telegram_messages WHERE id=? AND in_scope=1", (message_id,)).fetchone()
        if row is None:
            raise NotFoundError("消息不存在或已不在可见范围")
        message = dict(row)
        reviews = connection.execute("""SELECT id,event_kind,status,note,reviewer,created_at
            FROM telegram_message_reviews WHERE message_id=? ORDER BY created_at,id""", (message_id,)).fetchall()
    fields = _analysis_fields(message)
    outbound = _message_references(fields)
    try:
        own_reference = (normalize_source_username(message["source_username"]), int(message["message_id"]))
    except (ValueError, TypeError):
        own_reference = None
    profiles, profile_terms = [], set()
    if include_profiles:
        from darkweb_collector import enterprise_focus_sources as sources
        for enterprise in sources.list_enterprise_objects():
            matches = sources.analysis_identifiers(fields, enterprise["profile"])
            if not matches:
                continue
            profiles.append((enterprise, matches))
            profile_terms.update(term for _, term, strength in sources._typed_terms(enterprise["profile"])
                                 if strength != "guarded" and len(term) >= 3 and "[已隐藏" not in term)
    title = redact_text(next((line.strip() for line in message["text"].splitlines() if line.strip()), ""), 120) or "图片或附件消息"
    events = []
    def add(identifier, kind, value, label, basis, **extra):
        try:
            point = _timestamp(value)
        except (ValueError, TypeError, OverflowError):
            return
        if point:
            events.append({"id": identifier, "kind": kind, "time": point, "message_id": message_id,
                           "telegram_message_id": message["message_id"], "title": title,
                           "label": label, "time_basis": basis, **extra})
    add("published:"+message_id, "publication", message["published_at"], "来源发布时间", "source_publication")
    add("observed:"+message_id, "observed", message["first_seen_at"], "首次采集到该消息", "source_first_seen")
    add("edited:"+message_id, "changed", message["edited_at"], "来源提供的最近编辑时间", "source_edit_time")
    labels = {"pending": "恢复待复核", "relevant": "标记相关线索", "false_positive": "标记误报"}
    for event in reviews:
        changed = event["event_kind"] == "changed"
        add("history:"+event["id"], "changed" if changed else "review", event["created_at"],
            "本系统发现消息版本变化" if changed else labels.get(event["status"], "复核记录"),
            "content_change_observed" if changed else "review_record",
            actor=redact_text(event["reviewer"], 100), note=redact_text(event["note"], 500), status=event["status"])
    events.sort(key=lambda item: (item["time"], item["id"]))
    conditions, params = [], []
    text_expression = "LOWER(m.text || ' ' || CASE WHEN m.ocr_status='done' THEN m.ocr_text ELSE '' END)"
    if message["content_hash"] and message["text"].strip():
        conditions.append("m.content_hash=? AND TRIM(m.text)<>''")
        params.append(message["content_hash"])
    for username, number in outbound:
        conditions.append("(m.source_username=? AND m.message_id=?)")
        params.extend((username, number))
    needles = set(profile_terms)
    if own_reference:
        needles.add(f"t.me/{own_reference[0]}/{own_reference[1]}")
        needles.add(f"t.me/s/{own_reference[0]}/{own_reference[1]}")
    for needle in sorted(needles):
        conditions.append(text_expression + " LIKE ? ESCAPE '\\'")
        params.append("%" + str(needle).lower().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%")
    related = []
    if conditions:
        with get_db_connection() as connection:
            _schema(connection)
            sql = """SELECT m.id,m.message_id,m.source_username,m.source_title,m.url,m.text,m.ocr_status,m.ocr_text,
                m.content_hash,m.published_at,m.first_seen_at FROM telegram_messages m
                WHERE m.in_scope=1 AND m.id<>? AND (""" + " OR ".join(conditions) + ")"
            rows = connection.iter_rows(sql, (message_id, *params), batch_size=100) if hasattr(connection, "iter_rows") else connection.execute(sql, (message_id, *params))
            for raw in rows:
                item = dict(raw)
                other_fields = _analysis_fields(item)
                reasons = []
                if message["content_hash"] and message["text"].strip() and item["text"].strip() and item["content_hash"] == message["content_hash"]:
                    reasons.append({"kind": "same_content", "term": "", "excerpt": "",
                                    "label": "本库观察到相同正文，不代表真实转发"})
                target = (item["source_username"], int(item["message_id"]))
                if target in outbound:
                    link = outbound[target]
                    reasons.append({"kind": "message_link", "direction": "outbound", "term": link["url"],
                                    "excerpt": link["excerpt"], "label": "当前消息文字指向此消息", "field": link["field"]})
                incoming = _message_references(other_fields)
                if own_reference and own_reference in incoming:
                    link = incoming[own_reference]
                    reasons.append({"kind": "message_link", "direction": "inbound", "term": link["url"],
                                    "excerpt": link["excerpt"], "label": "此消息文字指向当前消息", "field": link["field"]})
                for enterprise, selected_matches in profiles:
                    matches = sources.analysis_identifiers(other_fields, enterprise["profile"])
                    if not matches:
                        continue
                    selected_terms = {match["term"].casefold() for match in selected_matches}
                    shared = [match for match in matches if match["term"].casefold() in selected_terms]
                    match = (shared or matches)[0]
                    reasons.append({"kind": "enterprise_identifier", "term": match["term"],
                                    "selected_term": selected_matches[0]["term"],
                                    "enterprise_id": enterprise["id"], "enterprise_name": enterprise["name"],
                                    "excerpt": match.get("excerpt") or "", "field": match.get("field") or "",
                                    "label": "命中同一企业画像的具体标识，仅作关联阅读"})
                if reasons:
                    related.append({"id": item["id"], "message_id": item["message_id"],
                        "title": redact_text(next((line.strip() for line in item["text"].splitlines() if line.strip()), ""), 160) or "图片或附件消息",
                        "source_title": redact_text(item["source_title"], 120), "source_username": item["source_username"],
                        "url": item["url"], "published_at": item["published_at"], "time": item["published_at"] or item["first_seen_at"],
                        "reasons": reasons})
    related.sort(key=lambda item: (item["time"], item["id"]), reverse=True)
    return {"message_id": message_id, "timeline": events, "related": related[:int(limit)],
            "related_total": len(related), "scope": "stored_authorized_messages",
            "profile_matching_enabled": bool(include_profiles), "propagation_semantics": "observed_identical_content_not_forward_count",
            "history_note": "仅展示已有发布时间、首次采集、已记录的编辑/版本变化和复核；未留存的早期变化不补造"}
