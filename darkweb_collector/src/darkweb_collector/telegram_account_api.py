from __future__ import annotations

import os
from typing import Literal

from fastapi import APIRouter, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.routing import APIRoute
from pydantic import BaseModel, Field

from darkweb_collector import telegram_account as account
from darkweb_collector import telegram_translation as translation


class _PrivateRoute(APIRoute):
    def get_route_handler(self):
        original = super().get_route_handler()

        async def handle(request):
            try:
                response = await original(request)
            except RequestValidationError:
                response = JSONResponse(status_code=422, content={"detail": "连接配置或授权输入格式不正确。"})
            except account.AccountError as error:
                headers = {"Retry-After": str(error.retry_after)} if error.retry_after else None
                response = JSONResponse(status_code=error.code, content={"detail": str(error)}, headers=headers)
            except HTTPException as error:
                response = JSONResponse(status_code=error.status_code, content={"detail": error.detail}, headers=error.headers)
            response.headers["Cache-Control"] = "no-store"
            return response

        return handle


router = APIRouter(prefix="/api/social-monitoring/telegram/account", tags=["social-telegram-account"], route_class=_PrivateRoute)


class AccountConfig(BaseModel):
    api_id: int = Field(gt=0, lt=2**31, strict=True)
    api_hash: str = Field(default="", max_length=64)
    proxy_url: str = Field(default="", max_length=2048)
    clear_proxy: bool = False


class TranslationConfig(BaseModel):
    provider: Literal["qwen-mt-flash", "volcengine"] = translation.PROVIDER
    workspace_id: str = Field(default="", max_length=63)
    api_key: str = Field(default="", max_length=256, repr=False)
    access_key_id: str = Field(default="", max_length=256, repr=False)
    secret_access_key: str = Field(default="", max_length=256, repr=False)


class LoginCode(BaseModel):
    phone_number: str = Field(min_length=1, max_length=32)


class LoginVerify(BaseModel):
    code: str = Field(default="", max_length=16)
    password: str = Field(default="", max_length=256)


def _admin(request: Request) -> str:
    if os.environ.get("DARKWEB_API_AUTH_DISABLED") == "1":
        return "local"
    user = getattr(request.state, "current_user", None)
    if not user:
        raise HTTPException(status_code=401, detail="未登录或登录已过期")
    if user.get("role") != "admin":
        raise HTTPException(status_code=403, detail="仅管理员可以管理 Telegram 连接配置")
    return str(user.get("username") or "admin")


@router.get("")
async def get_account(request: Request) -> dict:
    return await account.status(_admin(request))


@router.get("/sources")
async def get_account_sources(request: Request) -> dict:
    _admin(request)
    return await account.list_public_sources()


@router.put("")
async def save_account(request: Request, payload: AccountConfig) -> dict:
    return await account.save(_admin(request), **payload.model_dump())


@router.get("/translation")
def get_translation_config(request: Request) -> dict:
    _admin(request)
    return translation.translation_config()


@router.put("/translation")
def save_translation_config(request: Request, payload: TranslationConfig) -> dict:
    _admin(request)
    return translation.save_config(**payload.model_dump())


@router.post("/login/code")
async def send_login_code(request: Request, payload: LoginCode) -> dict:
    return await account.send_code(_admin(request), payload.phone_number)


@router.post("/login/verify")
async def verify_login(request: Request, payload: LoginVerify) -> dict:
    return await account.verify(_admin(request), **payload.model_dump())


@router.post("/login/cancel")
async def cancel_login(request: Request) -> dict:
    return await account.cancel(_admin(request))


@router.post("/test")
async def test_connection(request: Request) -> dict:
    return await account.test(_admin(request))


@router.delete("/session")
async def disconnect_account(request: Request) -> dict:
    return await account.delete_session(_admin(request))
