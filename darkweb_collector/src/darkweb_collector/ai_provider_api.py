from __future__ import annotations

import os
from typing import Any

from fastapi import APIRouter, Body, HTTPException, Request, Response

from darkweb_collector import ai_providers
from darkweb_collector.ai_provider_catalog import catalog
from darkweb_collector.ai_provider_settings import (
    NATIVE_WEB_PROVIDERS, ProviderError, describe_settings, load_settings, model_list_settings, save_settings,
)


router = APIRouter(prefix="/api/ai-assistant", tags=["AI 情报问答"])


def require_ai_user(request: Request, *, admin: bool = False) -> dict:
    if os.environ.get("DARKWEB_API_AUTH_DISABLED") == "1":
        return {"username": "local", "role": "admin", "modules": []}
    user = getattr(request.state, "current_user", None)
    if not user:
        raise HTTPException(status_code=401, detail="未登录或登录已过期")
    if user.get("role") != "admin":
        if admin:
            raise HTTPException(status_code=403, detail="仅管理员可以配置或测试模型服务")
        if "ai_assistant" not in (user.get("modules") or []):
            raise HTTPException(status_code=403, detail="当前账号没有 AI 情报问答权限")
    return user


@router.get("/status")
def provider_status(request: Request, response: Response) -> dict:
    require_ai_user(request)
    response.headers["Cache-Control"] = "no-store"
    try:
        settings = describe_settings()
        return {key: settings[key] for key in ("model_configured", "web_enabled", "web_provider", "web_configured",
                                               "native_web_ready", "native_web_label", "native_web_budget", "deep_web_ready",
                                               "deep_search_query_limit", "deep_search_document_limit")}
    except ProviderError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from None


@router.get("/settings")
def provider_settings(request: Request, response: Response) -> dict:
    require_ai_user(request, admin=True)
    response.headers["Cache-Control"] = "no-store"
    try:
        return describe_settings()
    except ProviderError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from None


@router.get("/settings/providers")
def provider_catalog(request: Request, response: Response) -> dict:
    require_ai_user(request, admin=True)
    response.headers["Cache-Control"] = "no-store"
    return catalog()


@router.put("/settings")
def update_provider_settings(request: Request, response: Response, payload: Any = Body(None)) -> dict:
    require_ai_user(request, admin=True)
    response.headers["Cache-Control"] = "no-store"
    # Validate write-only fields in save_settings. Generic request-model errors
    # can include the rejected API key as part of their validation input.
    try:
        return save_settings(payload).public()
    except ProviderError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from None


@router.post("/settings/test")
def test_provider_connection(request: Request, response: Response, payload: Any = Body(None)) -> dict:
    require_ai_user(request, admin=True)
    response.headers["Cache-Control"] = "no-store"
    target = payload.get("target") if isinstance(payload, dict) else None
    if target not in ("model", "web"):
        raise HTTPException(status_code=422, detail="请指定 model 或 web 连接测试")
    try:
        settings = load_settings()
        if target == "model":
            ai_providers.call_model(settings, [{"role": "user", "content": "请只回复 OK。"}], max_output_tokens=512)
            message = "模型 API 连接成功，已收到有效文本"
        else:
            ai_providers.search_web(settings, "网络安全公开公告", limit=1)
            provider = NATIVE_WEB_PROVIDERS.get(settings.web_provider)
            message = f"已完成模型自带联网检索（{provider}）" if provider else "Exa 公网检索连接成功，已收到有效响应"
        return {"ok": True, "message": message}
    except ProviderError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from None


@router.post("/settings/models")
def available_models(request: Request, response: Response, payload: Any = Body(None)) -> dict:
    require_ai_user(request, admin=True)
    response.headers["Cache-Control"] = "no-store"
    try:
        return ai_providers.list_models(model_list_settings({} if payload is None else payload))
    except ProviderError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc), headers={"Cache-Control": "no-store"}) from None
