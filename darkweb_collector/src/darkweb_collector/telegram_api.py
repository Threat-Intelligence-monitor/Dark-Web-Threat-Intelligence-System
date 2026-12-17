from __future__ import annotations

from datetime import date, datetime, timedelta, timezone
import os
from typing import Literal

from fastapi import APIRouter, HTTPException, Query, Request, Response
from pydantic import BaseModel, Field

from darkweb_collector import telegram_collector as collector
from darkweb_collector import telegram_monitoring as monitoring
from darkweb_collector import telegram_ocr as ocr
from darkweb_collector.telegram_translation import TranslationUnavailable, current_provider, translate_message


router = APIRouter(prefix="/api/social-monitoring/telegram", tags=["social-telegram"])


class TelegramSourceRequest(BaseModel):
    username: str = Field(min_length=1, max_length=200)
    title: str = Field(default="", max_length=120)
    mode: Literal["public_preview", "telegram"] = "public_preview"
    enabled: bool = True
    interval_minutes: int = Field(default=30, ge=5, le=1440)
    max_messages: int = Field(default=100, ge=1, le=500)
    include_terms: list[str] = Field(default_factory=list, max_length=50)
    exclude_terms: list[str] = Field(default_factory=list, max_length=50)


class TelegramHistoryRequest(BaseModel):
    date_from: date
    date_to: date
    max_messages: int = Field(default=500, ge=1, le=500)


class TelegramReviewRequest(BaseModel):
    status: Literal["pending", "relevant", "false_positive"]
    note: str = Field(default="", max_length=2000)
    content_version: str = Field(pattern=r"^[0-9a-f]{64}$")


class TelegramTranslationRequest(BaseModel):
    target_language: Literal["original", "zh-CN", "en"]
    content_version: str = Field(pattern=r"^[0-9a-f]{64}$")
    scope: Literal["message", "ocr"] = "message"


def _require_access(request: Request, response: Response, *, admin: bool = False) -> dict:
    response.headers["Cache-Control"] = "no-store"
    if os.environ.get("DARKWEB_API_AUTH_DISABLED") == "1":
        return {"username": "local", "role": "admin"}
    user = getattr(request.state, "current_user", None)
    if not user:
        raise HTTPException(status_code=401, detail="未登录或登录已过期")
    if user.get("role") == "admin":
        return user
    if admin or "social_monitoring" not in (user.get("modules") or []):
        raise HTTPException(status_code=403, detail="当前账号没有此 Telegram 监测操作权限")
    return user


def _http_error(error: ValueError | RuntimeError) -> HTTPException:
    if isinstance(error, monitoring.NotFoundError):
        return HTTPException(status_code=404, detail=str(error))
    if isinstance(error, RuntimeError):
        return HTTPException(status_code=409, detail=str(error))
    return HTTPException(status_code=400, detail=str(error))


@router.get("/status")
def status(request: Request, response: Response) -> dict:
    _require_access(request, response)
    ocr_status = ocr.status()
    return {
        "collector": collector.status(),
        "metrics": monitoring.get_status(),
        "coverage": {
            "limited": True,
            "message": "仅监测手动添加的公开来源。公开页面模式采集近期可见消息；账号模式取决于该公开来源的可访问性。",
        },
        "features": {"ocr": ocr_status["available"], "translation": True, "media_download": False, "media_preview": True},
        "ocr": ocr_status,
        "translation": {"languages": ["original", "zh-CN", "en"], "mode": "on_demand_online", "provider": current_provider()},
        "account_setup_command": "python scripts/telegram_login.py",
    }


@router.get("/sources")
def sources(request: Request, response: Response) -> list[dict]:
    _require_access(request, response)
    return monitoring.list_sources()


@router.post("/sources", status_code=201)
def create_source(request: Request, response: Response, payload: TelegramSourceRequest) -> dict:
    _require_access(request, response, admin=True)
    try:
        return monitoring.save_source(payload.model_dump())
    except (ValueError, RuntimeError) as error:
        raise _http_error(error) from error


@router.put("/sources/{source_id}")
def update_source(request: Request, response: Response, source_id: str, payload: TelegramSourceRequest) -> dict:
    _require_access(request, response, admin=True)
    try:
        return monitoring.save_source(payload.model_dump(), source_id)
    except (ValueError, RuntimeError) as error:
        raise _http_error(error) from error


@router.delete("/sources/{source_id}")
def delete_source(request: Request, response: Response, source_id: str) -> dict:
    _require_access(request, response, admin=True)
    try:
        if not monitoring.delete_source(source_id):
            raise HTTPException(status_code=404, detail="监测来源不存在")
        return {"ok": True, "history_retained": True}
    except (ValueError, RuntimeError) as error:
        raise _http_error(error) from error


@router.post("/sources/{source_id}/scan", status_code=202)
def scan_source(request: Request, response: Response, source_id: str) -> dict:
    _require_access(request, response, admin=True)
    try:
        return collector.queue_scan(source_id)
    except (ValueError, RuntimeError) as error:
        raise _http_error(error) from error


@router.post("/sources/{source_id}/history", status_code=202)
def backfill_source(request: Request, response: Response, source_id: str, payload: TelegramHistoryRequest) -> dict:
    _require_access(request, response, admin=True)
    today = datetime.now(timezone(timedelta(hours=8))).date()
    if not payload.date_from <= payload.date_to <= today:
        raise HTTPException(status_code=400, detail="请选择有效的历史日期范围，结束日期最晚为北京时间今天。")
    history = {"history_from": payload.date_from.isoformat(), "history_to": payload.date_to.isoformat(),
               "history_limit": payload.max_messages}
    try:
        return collector.queue_scan(source_id, history=history)
    except (ValueError, RuntimeError) as error:
        raise _http_error(error) from error


@router.get("/runs")
def runs(request: Request, response: Response, source_id: str | None = None,
         limit: int = Query(30, ge=1, le=100)) -> list[dict]:
    _require_access(request, response)
    return monitoring.list_runs(source_id, limit=limit)


@router.get("/messages")
def messages(
    request: Request,
    response: Response,
    q: str = Query("", max_length=300),
    source_id: str = Query("", max_length=64),
    exclude_source_id: str = Query("", max_length=64),
    sender: str = Query("", max_length=200),
    exclude_sender: str = Query("", max_length=200),
    date_from: str = Query("", max_length=40),
    date_to: str = Query("", max_length=40),
    value_level: Literal["", "high", "medium", "low"] = "",
    event_type: Literal["", "data_leak", "attack", "vulnerability", "other"] = "",
    has_media: bool | None = None,
    media_type: Literal["", "photo", "video", "document", "audio", "voice", "sticker", "other"] = "",
    review_status: Literal["", "pending", "relevant", "false_positive"] = "",
    page: int = Query(1, ge=1, le=100000),
    page_size: int = Query(30, ge=1, le=100),
) -> dict:
    _require_access(request, response)
    try:
        return monitoring.search_messages(
            q=q, source_id=source_id, exclude_source_id=exclude_source_id,
            sender=sender, exclude_sender=exclude_sender, date_from=date_from,
            date_to=date_to, value_level=value_level, event_type=event_type,
            has_media=has_media, media_type=media_type, review_status=review_status, page=page, page_size=page_size,
        )
    except ValueError as error:
        raise _http_error(error) from error


@router.get("/messages/{message_id}")
def message(request: Request, response: Response, message_id: str) -> dict:
    _require_access(request, response)
    result = monitoring.get_message(message_id)
    if not result:
        raise HTTPException(status_code=404, detail="消息不存在")
    return result


@router.get("/messages/{message_id}/context")
def context(request: Request, response: Response, message_id: str,
            before: int = Query(10, ge=0, le=50), after: int = Query(10, ge=0, le=50)) -> dict:
    _require_access(request, response)
    try:
        return monitoring.get_context(message_id, before=before, after=after)
    except ValueError as error:
        raise _http_error(error) from error


@router.get("/messages/{message_id}/analysis")
def analysis(request: Request, response: Response, message_id: str, limit: int = Query(30, ge=1, le=50)) -> dict:
    _require_access(request, response)
    try:
        return monitoring.message_analysis(message_id, limit=limit, include_profiles=False)
    except (ValueError, RuntimeError) as error:
        raise _http_error(error) from error


@router.get("/messages/{message_id}/propagation")
def propagation(request: Request, response: Response, message_id: str,
                page: int = Query(1, ge=1, le=100000), page_size: int = Query(50, ge=1, le=100)) -> dict:
    _require_access(request, response)
    try:
        return monitoring.get_propagation(message_id, page=page, page_size=page_size)
    except ValueError as error:
        raise _http_error(error) from error


@router.post("/messages/{message_id}/review")
def review(request: Request, response: Response, message_id: str, payload: TelegramReviewRequest) -> dict:
    user = _require_access(request, response)
    try:
        return monitoring.review_message(message_id, payload.status, payload.note,
                                         str(user.get("username") or ""), expected_version=payload.content_version)
    except (ValueError, RuntimeError) as error:
        raise _http_error(error) from error


@router.post("/messages/{message_id}/translation")
def translation(request: Request, response: Response, message_id: str, payload: TelegramTranslationRequest) -> dict:
    _require_access(request, response)
    try:
        return translate_message(message_id, payload.target_language, payload.content_version, scope=payload.scope)
    except TranslationUnavailable as error:
        raise HTTPException(status_code=502, detail=str(error)) from error
    except (ValueError, RuntimeError) as error:
        raise _http_error(error) from error


@router.post("/messages/{message_id}/ocr", status_code=202)
def recognize_image(request: Request, response: Response, message_id: str) -> dict:
    _require_access(request, response)
    try:
        ocr.request(message_id)
        return monitoring.get_message(message_id)
    except ocr.OcrUnavailable as error:
        raise HTTPException(status_code=503, detail=str(error)) from error
    except (ValueError, RuntimeError) as error:
        raise _http_error(error) from error
