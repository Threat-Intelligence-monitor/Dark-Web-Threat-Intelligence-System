from __future__ import annotations

import importlib
import logging
import os
import secrets
import time
from pathlib import Path
from typing import Annotated, Literal
from threading import Lock, Thread
from urllib.parse import unquote
from darkweb_collector.detail_artifacts import native_artifact_path

from fastapi import Body, FastAPI, Query
from fastapi import HTTPException
from fastapi import Request
from fastapi import Response
from fastapi import WebSocket
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.gzip import GZipMiddleware
from pydantic import BaseModel, Field, SecretStr

from darkweb_collector.chaojiying import (
    ChaojiyingConfigError,
    chaojiying_config_status,
    chaojiying_configured,
    delete_chaojiying_config,
    save_chaojiying_config,
)
from darkweb_collector.changan_auto_login import (
    ChanganAutoLoginConfigError,
    ChanganAutoLoginTestError,
    changan_auto_login_config_status,
    delete_changan_auto_login_config,
    save_changan_auto_login_config,
    test_changan_auto_login_config,
)
from darkweb_collector.bot_assistant import (
    BotAssistantError,
    bot_config_status,
    build_markdown_payload,
    build_text_payload,
    delete_bot_config,
    ensure_wecom_aibot_listener,
    load_bot_config,
    post_bot_payload,
    send_intelligence_digest,
    set_bot_config,
)
from darkweb_collector.dingtalk_bot import (
    DingTalkBotError,
    delete_dingtalk_config,
    dingtalk_config_status,
    load_dingtalk_config,
    post_dingtalk_markdown,
    set_dingtalk_config,
)
from darkweb_collector.api_actions import (
    dispatch_run_all_enabled_sites_once,
    dispatch_run_code_monitoring_once,
    dispatch_run_netdisk_monitoring_once,
    dispatch_run_ransomware_sync_once,
    dispatch_run_site,
    dispatch_run_vulnerability_sync_once,
    get_code_monitoring_continuous_status,
    get_continuous_dispatch_status,
    get_document_exposure_monitoring_continuous_status,
    get_netdisk_monitoring_continuous_status,
    probe_site_connectivity,
    get_ransomware_sync_status,
    get_vulnerability_sync_status,
    start_code_monitoring_dispatch,
    start_document_exposure_monitoring_dispatch,
    start_netdisk_monitoring_dispatch,
    start_ransomware_sync_dispatch,
    start_site_connectivity_monitor,
    start_continuous_dispatch,
    start_vulnerability_sync_dispatch,
    stop_code_monitoring_dispatch,
    stop_document_exposure_monitoring_dispatch,
    stop_netdisk_monitoring_dispatch,
    stop_ransomware_sync_dispatch,
    stop_continuous_dispatch,
    stop_vulnerability_sync_dispatch,
    update_site_enabled,
)
from darkweb_collector.auth_accounts import (
    ASSIGNABLE_MODULES,
    create_account as create_stored_auth_account,
    delete_account as delete_stored_auth_account,
    get_account as get_stored_auth_account,
    list_accounts as list_stored_auth_accounts,
    normalize_modules,
    update_account as update_stored_auth_account,
    update_account_profile as update_stored_auth_account_profile,
    update_account_password,
    verify_password as verify_stored_password,
)
import darkweb_collector.api_data as api_data_module
from darkweb_collector.document_exposure import (
    add_document_exposure_review,
    build_document_exposure_detail,
    list_exposure_scan_runs_payload,
    build_document_exposure_summary,
    ensure_netdisk_source_health_defaults,
    list_document_exposures_payload,
    list_document_exposures_page_payload,
    list_netdisk_source_health_payload,
    list_netdisk_source_states_payload,
    list_watchlists_payload,
    netdisk_source_policy,
    reset_netdisk_source_states_payload,
    delete_watchlist_payload,
    save_watchlist_payload,
    scan_watchlist_once,
)
from darkweb_collector.code_monitoring import (
    add_code_monitoring_review,
    build_code_hit_detail,
    build_code_monitoring_summary,
    delete_code_watchlist_payload,
    list_code_hits_payload,
    list_code_scan_runs_payload,
    list_code_watchlists_payload,
    search_code_hits_page,
    save_code_watchlist_payload,
    scan_code_watchlist_once,
    warm_code_monitoring_cache,
)
from darkweb_collector.social_monitoring import (
    ENGINES as SOCIAL_ENGINES,
    get_hit as get_social_hit,
    get_watchlist as get_social_watchlist,
    list_hits as list_social_hits,
    list_scans as list_social_scans,
    list_watchlists as list_social_watchlists,
    public_hit_preview as get_social_preview,
    review_hit as review_social_hit,
    save_watchlist as save_social_watchlist,
    start_manual_scan as start_social_scan,
    start_social_worker,
    stop_social_worker,
)
from darkweb_collector.document_exposure_sessions import (
    auto_detect_platform_sessions,
    build_platform_session_payloads,
    launch_platform_login,
    remove_platform_session,
    save_platform_session,
    visible_platform_login_available,
    verify_platform_session,
)
from darkweb_collector.document_exposure_platforms import list_exposure_platforms
from darkweb_collector.github_app_auth import (
    GitHubAppConfigError,
    GitHubAppConnectionError,
    delete_github_app_config,
    github_app_config_status,
    save_github_app_config,
)
from darkweb_collector.remote_browser_sessions import (
    close_remote_browser_login,
    control_remote_browser,
    finish_remote_browser_login,
    get_remote_browser_state,
    proxy_remote_browser_rfb,
    proxy_remote_browser_stream,
    start_remote_browser_login,
)
from darkweb_collector.config import get_site_config
import darkweb_collector.monitoring_rules as monitoring_rules_module
import darkweb_collector.normalized_intelligence as normalized_intelligence_module
from darkweb_collector.normalization_runtime import (
    start_normalization_worker,
    stop_normalization_worker,
)
from darkweb_collector.db import (
    get_db_connection,
    list_monitoring_keyword_notifications,
    reconcile_stale_crawl_jobs,
)
from darkweb_collector.ransomware_live import get_ransomware_live_config_status, set_ransomware_live_api_key
from darkweb_collector.runtime import output_root, user_data_root
from darkweb_collector.session_cookies import (
    clear_session_cookie,
    get_session_cookie_status,
    list_cookie_capable_sites,
    set_session_cookie,
)
from darkweb_collector.tor_bridge_control import (
    get_tor_bridge_status,
    save_tor_bridge_settings,
    start_tor_bridge,
    start_tor_bridge_recovery,
    stop_tor_bridge,
    stop_tor_bridge_recovery,
    write_torrc,
)
from darkweb_collector.version_check import build_version_status, current_version_payload
from darkweb_collector.system_diagnostics import (
    DiagnosticBusyError,
    DiagnosticError,
    DiagnosticRequest,
    catalog as diagnostics_catalog,
    run_check as run_diagnostic_check,
)
from darkweb_collector.watchlist_notifications import (
    delete_watchlist_dingtalk_config,
    delete_watchlist_dingtalk_endpoint,
    delete_watchlist_wechat_config,
    ensure_watchlist_wecom_listeners,
    get_watchlist_notification_profile,
    save_watchlist_notification_profile,
    send_watchlist_test,
    set_watchlist_dingtalk_config,
    set_watchlist_wechat_config,
)
from darkweb_collector.self_update import (
    SelfUpdateError,
    read_public_update_status,
    start_self_update,
)
from darkweb_collector.migration_api import router as migration_router


class ApiGZipMiddleware:
    def __init__(self, app, minimum_size: int = 1024, compresslevel: int = 5) -> None:
        self.app = app
        self.gzip = GZipMiddleware(app, minimum_size=minimum_size, compresslevel=compresslevel)

    async def __call__(self, scope, receive, send) -> None:
        if scope.get("type") == "http" and str(scope.get("path") or "").startswith("/api/"):
            await self.gzip(scope, receive, send)
            return
        await self.app(scope, receive, send)


APP_VERSION = current_version_payload()["version"]
app = FastAPI(title="Darkweb Collector API", version=APP_VERSION)
app.include_router(migration_router)
logger = logging.getLogger("darkweb_collector.api")
_warmup_lock = Lock()
_warmup_started = False
_auth_lock = Lock()
_auth_sessions: dict[str, dict[str, object]] = {}
_api_auto_reload_enabled = os.environ.get("DARKWEB_API_AUTO_RELOAD") == "1"
collector_output_dir = output_root()
native_artifact_path(collector_output_dir).mkdir(parents=True, exist_ok=True)

AUTH_EXEMPT_PATHS = {
    "/api/auth/login",
    "/api/health",
    "/api/system/version",
    "/api/system/update/status",
    # The console page is HTML that collects a token itself; the data it reads
    # still goes through the authorized API routes.
    "/api/collector-console",
}
def _auth_enabled() -> bool:
    return os.environ.get("DARKWEB_API_AUTH_DISABLED") != "1"


def _auth_username() -> str:
    return os.environ.get("DARKWEB_AUTH_USERNAME", "admin")


def _default_auth_password_file() -> Path:
    return user_data_root() / "auth-password.txt"


def _auth_password_file_path() -> Path:
    password_file = os.environ.get("DARKWEB_AUTH_PASSWORD_FILE", "").strip()
    return Path(password_file) if password_file else _default_auth_password_file()


def _auth_password() -> str:
    password = os.environ.get("DARKWEB_AUTH_PASSWORD", "").strip()
    if password:
        return password

    password_path = _auth_password_file_path()
    with _auth_lock:
        try:
            password = password_path.read_text(encoding="utf-8").strip()
        except OSError:
            password = ""
        if not password:
            password = secrets.token_urlsafe(24)
            _write_auth_password(password)
            logger.warning("Generated initial admin password file: %s", password_path)
    return password


def _write_auth_password(password: str) -> None:
    if os.environ.get("DARKWEB_AUTH_PASSWORD", "").strip():
        raise HTTPException(status_code=409, detail="DARKWEB_AUTH_PASSWORD is controlled by environment")

    password_path = _auth_password_file_path()
    password_path.parent.mkdir(parents=True, exist_ok=True)
    password_path.write_text(password, encoding="utf-8")
    try:
        os.chmod(password_path, 0o600)
    except OSError:
        pass


def _auth_session_ttl_seconds() -> int:
    try:
        return max(60, int(os.environ.get("DARKWEB_AUTH_TTL_SECONDS", "43200")))
    except ValueError:
        return 43200


def _is_bootstrap_admin(username: str) -> bool:
    return secrets.compare_digest(username, _auth_username())


def _admin_user_payload() -> dict[str, object]:
    username = _auth_username()
    return {
        "username": username,
        "display_name": "管理员",
        "role": "admin",
        "is_admin": True,
        "modules": list(ASSIGNABLE_MODULES),
        "enabled": True,
        "fixed": True,
    }


def _auth_user_payload(username: str) -> dict[str, object] | None:
    if _is_bootstrap_admin(username):
        return _admin_user_payload()
    account = get_stored_auth_account(username)
    if not account or not bool(account.get("enabled")):
        return None
    return account


def _extract_bearer_token(authorization: str) -> str:
    scheme, _, token = authorization.partition(" ")
    if scheme.lower() != "bearer":
        return ""
    return token.strip()


def _create_auth_session(username: str) -> tuple[str, float]:
    now = time.time()
    expires_at = now + _auth_session_ttl_seconds()
    token = secrets.token_urlsafe(32)
    with _auth_lock:
        _auth_sessions[token] = {
            "username": username,
            "created_at": now,
            "expires_at": expires_at,
        }
    return token, expires_at


def _get_auth_user(token: str) -> dict[str, object] | None:
    if not token:
        return None
    now = time.time()
    with _auth_lock:
        session = _auth_sessions.get(token)
        if not session:
            return None
        expires_at = float(session.get("expires_at") or 0)
        if expires_at < now:
            _auth_sessions.pop(token, None)
            return None
        return _auth_user_payload(str(session.get("username") or ""))


def _revoke_auth_session(token: str) -> None:
    if not token:
        return
    with _auth_lock:
        _auth_sessions.pop(token, None)


def _revoke_user_sessions(username: str) -> None:
    with _auth_lock:
        stale_tokens = [
            token
            for token, session in _auth_sessions.items()
            if str(session.get("username") or "").casefold() == username.casefold()
        ]
        for token in stale_tokens:
            _auth_sessions.pop(token, None)


def _require_admin(request: Request, *, action: str = "管理账号") -> dict[str, object]:
    user = getattr(request.state, "current_user", None)
    if not user or user.get("role") != "admin":
        raise HTTPException(status_code=403, detail=f"仅管理员可以{action}")
    return user


def _require_social_access(request: Request, *, admin: bool = False) -> dict[str, object]:
    if not _auth_enabled():
        return {"username": "local", "role": "admin"}
    user = getattr(request.state, "current_user", None)
    if not user:
        raise HTTPException(status_code=401, detail="未登录或登录已过期")
    if user.get("role") == "admin":
        return user
    if admin or "social_monitoring" not in (user.get("modules") or []):
        raise HTTPException(status_code=403, detail="当前账号没有社交平台监测权限")
    return user


def _requires_auth(request: Request) -> bool:
    path = request.url.path
    if request.method != "OPTIONS" and (path == "/healthcheck/api" or path.startswith("/healthcheck/api/")):
        return True
    if not _auth_enabled() or request.method == "OPTIONS":
        return False
    if not path.startswith("/api/") or path in AUTH_EXEMPT_PATHS:
        return False
    return True


def _reload_api_modules():
    if not _api_auto_reload_enabled:
        return api_data_module
    importlib.reload(normalized_intelligence_module)
    importlib.reload(monitoring_rules_module)
    return importlib.reload(api_data_module)


app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:5174",
        "http://127.0.0.1:5174",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
app.add_middleware(ApiGZipMiddleware, minimum_size=1024, compresslevel=5)

app.mount(
    "/collector-output",
    StaticFiles(directory=str(native_artifact_path(collector_output_dir)), html=False),
    name="collector-output",
)


def _is_private_collector_output_path(path: str) -> bool:
    normalized = "/" + unquote(unquote(str(path or ""))).replace("\\", "/").strip().lstrip("/").lower()
    if normalized.startswith("/collector-output/") and any(
        part.startswith((".pending-", ".candidate-", ".artifact-lock-")) for part in normalized.split("/")
    ):
        return True
    private_prefix = "/collector-output/platform_sessions"
    return normalized == private_prefix or normalized.startswith(f"{private_prefix}/")


@app.middleware("http")
async def require_api_auth(request: Request, call_next):
    if _is_private_collector_output_path(request.url.path):
        return JSONResponse(status_code=404, content={"detail": "not found"})
    if not _requires_auth(request):
        return await call_next(request)
    token = _extract_bearer_token(request.headers.get("authorization", ""))
    user = _get_auth_user(token)
    if user is None:
        return JSONResponse(status_code=401, content={"detail": "未登录或登录已过期"})
    request.state.current_user = user
    return await call_next(request)


def _run_payload_warmup() -> None:
    started_at = time.perf_counter()
    try:
        _reload_api_modules().warm_api_payloads()
    except Exception:
        logger.exception("API warmup failed")
        return
    logger.info("API warmup completed in %.2fs", time.perf_counter() - started_at)


@app.on_event("startup")
def warm_payloads_on_startup() -> None:
    start_tor_bridge_recovery()
    try:
        with get_db_connection() as connection:
            reconciled_jobs = reconcile_stale_crawl_jobs(connection)
            connection.commit()
        if reconciled_jobs:
            logger.warning("reconciled %s stale crawl jobs during API startup", reconciled_jobs)
    except Exception:
        logger.exception("failed to reconcile stale crawl jobs during API startup")
    try:
        ensure_wecom_aibot_listener()
    except Exception:
        logger.exception("failed to start WeCom AI Bot listener")
    try:
        ensure_watchlist_wecom_listeners()
    except Exception:
        logger.exception("failed to start watchlist WeCom AI Bot listeners")
    try:
        ensure_netdisk_source_health_defaults()
    except Exception:
        logger.exception("failed to initialize netdisk source health records")
    try:
        start_site_connectivity_monitor()
    except Exception:
        logger.exception("failed to start daily site connectivity monitor")
    try:
        from darkweb_collector.session_refresh import start_worker as start_session_refresh_worker

        start_session_refresh_worker()
    except Exception:
        logger.exception("failed to start the session refresh worker")
    try:
        start_normalization_worker()
    except Exception:
        logger.exception("failed to start normalized intelligence background refresh")
    if os.environ.get("DARKWEB_SKIP_SOCIAL_MONITORING") != "1":
        try:
            start_social_worker()
        except Exception:
            logger.exception("failed to start social monitoring scheduler")
    global _warmup_started
    if os.environ.get("DARKWEB_SKIP_API_WARMUP") == "1":
        logger.info("skipping API warmup because DARKWEB_SKIP_API_WARMUP=1")
        return
    try:
        warm_code_monitoring_cache()
    except Exception:
        logger.exception("code monitoring cache warmup failed")
    with _warmup_lock:
        if _warmup_started:
            return
        _warmup_started = True
    Thread(target=_run_payload_warmup, name="api-payload-warmup", daemon=True).start()


@app.on_event("shutdown")
def stop_background_workers() -> None:
    stop_tor_bridge_recovery()
    stop_normalization_worker()
    stop_social_worker()
    try:
        from darkweb_collector.session_refresh import stop_worker as stop_session_refresh_worker

        stop_session_refresh_worker()
    except Exception:
        logger.exception("failed to stop the session refresh worker")


@app.get("/api/health")
def health() -> dict[str, str]:
    return {"status": "ok", "version": APP_VERSION}


@app.get("/api/system/version")
def system_version() -> dict:
    return build_version_status()


@app.get("/healthcheck", include_in_schema=False)
@app.get("/healthcheck/", include_in_schema=False)
def healthcheck_page() -> FileResponse:
    path = Path(__file__).resolve().parents[2] / "templates" / "healthcheck.html"
    return FileResponse(path, media_type="text/html", headers={"Cache-Control": "no-store"})


@app.get("/collector-console", include_in_schema=False)
@app.get("/collector-console/", include_in_schema=False)
@app.get("/api/collector-console", include_in_schema=False)
def collector_console_page() -> FileResponse:
    """Serve the queue and login console.

    The dashboard that ships with the product is a separate build, so this small
    standalone page is what an operator gets without rebuilding the front end.
    ``/api/collector-console`` exists because a reverse proxy may only forward
    ``/api/*`` to this service; the page itself is public and asks for the token.
    """
    path = Path(__file__).resolve().parents[2] / "templates" / "collector_console.html"
    return FileResponse(path, media_type="text/html", headers={"Cache-Control": "no-store"})


@app.get("/healthcheck/api", include_in_schema=False)
def system_diagnostics_catalog(request: Request) -> dict:
    _require_admin(request, action="执行系统诊断")
    return diagnostics_catalog()


@app.post("/healthcheck/api/run", include_in_schema=False)
def system_diagnostics_run(payload: DiagnosticRequest, request: Request) -> dict:
    user = _require_admin(request, action="执行系统诊断")
    try:
        return run_diagnostic_check(payload, str(user["username"]))
    except DiagnosticBusyError as exc:
        raise HTTPException(status_code=429, detail=str(exc)) from exc
    except DiagnosticError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/api/system/update/status")
def system_update_status() -> dict:
    return read_public_update_status()


@app.post("/api/system/update", status_code=202)
def system_update(request: Request) -> dict:
    _require_admin(request, action="更新系统")
    try:
        return start_self_update()
    except SelfUpdateError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


class AuthLoginRequest(BaseModel):
    username: str = ""
    account: str = ""
    password: str = ""


class AuthPasswordChangeRequest(BaseModel):
    current_password: str = ""
    new_password: str = ""


class AuthAccountCreateRequest(BaseModel):
    username: str = ""
    display_name: str = ""
    password: str = ""
    modules: list[str] = Field(default_factory=list)


class AuthAccountUpdateRequest(BaseModel):
    display_name: str = ""
    modules: list[str] = Field(default_factory=list)
    enabled: bool = True


class AuthAccountProfileUpdateRequest(BaseModel):
    username: str = ""
    display_name: str = ""
    new_password: str = ""


@app.post("/api/auth/login")
def auth_login(payload: AuthLoginRequest) -> dict:
    username = (payload.username or payload.account).strip()
    password = payload.password
    if _is_bootstrap_admin(username):
        authenticated = secrets.compare_digest(password, _auth_password())
        canonical_username = _auth_username()
    else:
        account = get_stored_auth_account(username, include_password=True)
        authenticated = bool(
            account
            and account.get("enabled")
            and verify_stored_password(password, str(account.get("password_hash") or ""))
        )
        canonical_username = str(account.get("username") or username) if account else username

    if not authenticated:
        raise HTTPException(status_code=401, detail="账号或密码错误")

    token, expires_at = _create_auth_session(canonical_username)
    return {
        "access_token": token,
        "token_type": "bearer",
        "expires_at": int(expires_at),
        "user": _auth_user_payload(canonical_username),
    }


@app.get("/api/auth/me")
def auth_me(request: Request) -> dict[str, object]:
    return getattr(request.state, "current_user", None) or _admin_user_payload()


@app.post("/api/auth/logout")
def auth_logout(request: Request) -> dict[str, bool]:
    token = _extract_bearer_token(request.headers.get("authorization", ""))
    _revoke_auth_session(token)
    return {"ok": True}


@app.post("/api/auth/change-password")
def auth_change_password(request: Request, payload: AuthPasswordChangeRequest) -> dict[str, bool]:
    current_password = payload.current_password
    new_password = payload.new_password.strip()
    if len(new_password) < 6:
        raise HTTPException(status_code=400, detail="new password must be at least 6 characters")

    user = getattr(request.state, "current_user", None) or _admin_user_payload()
    username = str(user.get("username") or "")
    if user.get("role") == "admin":
        if not secrets.compare_digest(current_password, _auth_password()):
            raise HTTPException(status_code=400, detail="current password is incorrect")
        _write_auth_password(new_password)
        return {"ok": True}

    account = get_stored_auth_account(username, include_password=True)
    if not account or not verify_stored_password(
        current_password,
        str(account.get("password_hash") or ""),
    ):
        raise HTTPException(status_code=400, detail="current password is incorrect")
    if not update_account_password(username, new_password):
        raise HTTPException(status_code=404, detail="账号不存在")
    return {"ok": True}


def _validated_account_modules(modules: list[str]) -> list[str]:
    try:
        return normalize_modules(modules)
    except ValueError as error:
        raise HTTPException(status_code=400, detail=str(error)) from error


def _validate_new_username(username: str) -> str:
    normalized = username.strip()
    if len(normalized) < 3 or len(normalized) > 64 or any(char.isspace() for char in normalized):
        raise HTTPException(status_code=400, detail="账号需为 3-64 个不含空格的字符")
    if normalized.casefold() == _auth_username().casefold():
        raise HTTPException(status_code=409, detail="该账号已存在")
    return normalized


@app.get("/api/auth/accounts")
def auth_accounts(request: Request) -> dict[str, list[dict[str, object]]]:
    _require_admin(request)
    return {"items": [_admin_user_payload(), *list_stored_auth_accounts()]}


@app.post("/api/auth/accounts", status_code=201)
def auth_account_create(request: Request, payload: AuthAccountCreateRequest) -> dict[str, object]:
    _require_admin(request)
    username = _validate_new_username(payload.username)
    password = payload.password.strip()
    if len(password) < 6:
        raise HTTPException(status_code=400, detail="密码至少需要 6 位")
    account = create_stored_auth_account(
        username=username,
        display_name=payload.display_name.strip() or username,
        password=password,
        modules=_validated_account_modules(payload.modules),
    )
    if account is None:
        raise HTTPException(status_code=409, detail="该账号已存在")
    return account


@app.put("/api/auth/accounts/{username}")
def auth_account_update(
    username: str,
    request: Request,
    payload: AuthAccountUpdateRequest,
) -> dict[str, object]:
    _require_admin(request)
    if username.casefold() == _auth_username().casefold():
        raise HTTPException(status_code=409, detail="固定管理员账号不能修改")
    account = update_stored_auth_account(
        username,
        display_name=payload.display_name.strip() or username,
        modules=_validated_account_modules(payload.modules),
        enabled=payload.enabled,
    )
    if account is None:
        raise HTTPException(status_code=404, detail="账号不存在")
    if not payload.enabled:
        _revoke_user_sessions(username)
    return account


@app.put("/api/auth/accounts/{username}/profile")
def auth_account_profile_update(
    username: str,
    request: Request,
    payload: AuthAccountProfileUpdateRequest,
) -> dict[str, object]:
    _require_admin(request)
    if username.casefold() == _auth_username().casefold():
        raise HTTPException(status_code=409, detail="固定管理员账号不能修改")

    current = get_stored_auth_account(username)
    if current is None:
        raise HTTPException(status_code=404, detail="账号不存在")

    new_username = _validate_new_username(payload.username or username)
    existing = get_stored_auth_account(new_username)
    if existing and str(existing.get("username") or "").casefold() != username.casefold():
        raise HTTPException(status_code=409, detail="该账号已存在")

    new_password = payload.new_password.strip()
    if new_password and len(new_password) < 6:
        raise HTTPException(status_code=400, detail="新密码至少需要 6 位")

    account = update_stored_auth_account_profile(
        username,
        new_username=new_username,
        display_name=payload.display_name.strip() or str(current.get("display_name") or new_username),
        new_password=new_password,
    )
    if account is None:
        raise HTTPException(status_code=409, detail="账号信息更新失败，登录账号可能已存在")
    if new_username.casefold() != username.casefold() or new_password:
        _revoke_user_sessions(username)
    return account


@app.delete("/api/auth/accounts/{username}")
def auth_account_delete(username: str, request: Request) -> dict[str, bool]:
    _require_admin(request)
    if username.casefold() == _auth_username().casefold():
        raise HTTPException(status_code=409, detail="固定管理员账号不能删除")
    if not delete_stored_auth_account(username):
        raise HTTPException(status_code=404, detail="账号不存在")
    _revoke_user_sessions(username)
    return {"ok": True}

@app.get("/api/intelligence")
def intelligence() -> dict:
    return _reload_api_modules().build_intelligence_payload()


@app.get("/api/intelligence/{page}")
def intelligence_page(page: str, limit: int | None = None, days: int = 7) -> dict:
    if page == "dashboard":
        if days not in {1, 7, 30}:
            raise HTTPException(status_code=422, detail="days 必须是 1、7 或 30")
        return _reload_api_modules().build_dashboard_payload(days=days)
    if limit is not None and not 1 <= limit <= 2000:
        raise HTTPException(status_code=422, detail="limit 必须在 1 到 2000 之间")
    try:
        return _reload_api_modules().build_intelligence_page_payload(page, limit=limit)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.get("/api/jobs/failures")
def job_failures(
    page: int = Query(1, ge=1),
    page_size: int = Query(30, ge=1, le=100),
    query: str = Query("", max_length=500),
    site: str = Query("", max_length=200),
) -> dict:
    return _reload_api_modules().build_failed_jobs_payload(page, page_size, query, site)


@app.get("/api/jobs")
def jobs() -> dict:
    return _reload_api_modules().build_jobs_payload()


def _require_collector_access(request: Request) -> None:
    if not _auth_enabled():
        return
    user = getattr(request.state, "current_user", None)
    if not user:
        raise HTTPException(status_code=401, detail="未登录或登录已过期")
    if user.get("role") != "admin" and "collector_control" not in (user.get("modules") or []):
        raise HTTPException(status_code=403, detail="当前账号没有采集管理权限")


@app.get("/api/collector/overview")
def collector_overview(request: Request, hours: int = Query(24), page: int = Query(1, ge=1),
                       page_size: int = Query(10, ge=1, le=100), q: str = Query("", max_length=200),
                       state: str = "all", attention_first: bool = False) -> dict:
    _require_collector_access(request)
    from darkweb_collector.collector_metrics import build_overview
    try:
        return build_overview(hours, page, page_size, q, state, attention_first)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.get("/api/collector/tasks")
def collector_tasks(request: Request, hours: int = Query(24), page: int = Query(1, ge=1),
                    page_size: int = Query(20, ge=1, le=100), q: str = Query("", max_length=200),
                    site: str = Query("", max_length=150), status: str = "") -> dict:
    _require_collector_access(request)
    from darkweb_collector.collector_metrics import build_task_history
    try:
        return build_task_history(hours, page, page_size, q, site, status)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.get("/api/collector/queue")
def collector_queue(request: Request, page: int = Query(1, ge=1),
                    page_size: int = Query(20, ge=1, le=200), site: str = Query("", max_length=150),
                    status: str = "", q: str = Query("", max_length=200)) -> dict:
    _require_collector_access(request)
    from darkweb_collector.collector_metrics import build_queue_view
    try:
        return build_queue_view(status=status, site=site, page=page, page_size=page_size, q=q)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.post("/api/collector/queue/retired/reset")
def collector_queue_reset_retired(request: Request, payload: dict | None = Body(None)) -> dict:
    """Put retired targets back in the queue after a site became reachable."""
    _require_collector_access(request)
    from darkweb_collector.crawl_frontier import reset_retired_frontier
    from darkweb_collector.db import get_db_connection

    body = payload or {}
    site = str(body.get("site_name") or "").strip()
    target = str(body.get("target_url") or "").strip()
    with get_db_connection() as connection:
        released = reset_retired_frontier(connection, site_names=[site] if site else None, target_url=target)
        connection.commit()
    logger.info("collector queue reset_retired site=%s target=%s released=%d", site or "all", target or "", released)
    return {"released": released, "site_name": site, "target_url": target}


@app.get("/api/events/search")
def event_search(
    response: Response,
    page: int = 1,
    page_size: int = 20,
    q: str = "",
    event_type: str = "all",
    sort: str = "latest",
    types: str = "",
    keyword: str = "",
    days: Annotated[int | None, Query(ge=0)] = None,
    severity: str = "",
    industry: str = "",
    region: str = "",
    country: str = "",
    attacker: str = "",
    min_risk_score: Annotated[int | None, Query(ge=0, le=100)] = None,
) -> dict:
    if page < 1:
        raise HTTPException(status_code=422, detail="page 必须大于等于 1")
    if not 1 <= page_size <= 100:
        raise HTTPException(status_code=422, detail="page_size 必须在 1 到 100 之间")
    query = q or keyword
    if len(query) > 200:
        raise HTTPException(status_code=422, detail="检索关键词不能超过 200 个字符")
    event_types = api_data_module.EVENT_SEARCH_TYPES
    selected_types = {
        kind.strip().lower().replace("_", "-")
        for kind in types.split(",")
        if kind.strip()
    }
    if event_type not in event_types or selected_types.difference(event_types):
        raise HTTPException(status_code=422, detail="不支持的事件类型")
    if sort not in api_data_module.SEARCH_ORDER:
        raise HTTPException(status_code=422, detail="不支持的排序方式")
    database_types = () if "all" in selected_types else tuple(sorted(event_types[kind] for kind in selected_types))
    query = query.strip()
    timings: dict[str, float] = {}
    payload = _reload_api_modules().build_event_search_payload(
        page=page,
        page_size=page_size,
        query=query,
        event_type=event_type,
        sort=sort,
        types=database_types,
        days=days,
        filters={
            "severity": severity, "industry": industry, "region": region, "country": country,
            "attacker": attacker, "min_risk_score": min_risk_score,
        },
        timings=timings,
    )
    response.headers["Server-Timing"] = ", ".join(
        f"{phase};dur={duration:.2f}" for phase, duration in timings.items()
    )
    logger.info("intelligence search query_chars=%d type=%s page=%d timings_ms=%s",
                len(query), event_type, page,
                {phase: round(duration, 2) for phase, duration in timings.items()})
    return payload


@app.get("/api/events/{event_id}")
def event_detail(event_id: str, translate_detail: bool = False) -> dict:
    payload = _reload_api_modules().build_event_detail(event_id, translate_detail=translate_detail)
    if payload is None:
        raise HTTPException(status_code=404, detail="event not found")
    return payload


@app.get("/api/vulnerabilities")
def vulnerabilities(
    severity: str | None = None,
    is_exploited: bool | None = None,
    days: int | None = None,
    limit: int | None = None,
) -> list[dict]:
    return _reload_api_modules().build_vulnerability_records(
        severity=severity,
        is_exploited=is_exploited,
        days=days,
        limit=limit,
    )


@app.get("/api/vulnerabilities/{event_id}")
def vulnerability_detail(event_id: str) -> dict:
    payload = _reload_api_modules().build_vulnerability_detail(event_id)
    if payload is None:
        raise HTTPException(status_code=404, detail="vulnerability event not found")
    return payload


class RunSiteRequest(BaseModel):
    site_name: str
    force: bool = True


class RunAllRequest(BaseModel):
    force: bool = True


class SetSiteEnabledRequest(BaseModel):
    enabled: bool


class VulnerabilitySyncRunRequest(BaseModel):
    limit: int = 300


class VulnerabilitySyncStartRequest(BaseModel):
    interval_seconds: int = 3600
    limit: int = 300


class RansomwareSyncRunRequest(BaseModel):
    limit: int = 0


class RansomwareSyncStartRequest(BaseModel):
    interval_seconds: int = 3600
    limit: int = 0


class RansomwareConfigRequest(BaseModel):
    api_key: str


class SessionCookieRequest(BaseModel):
    cookie: str = Field(min_length=1, max_length=16384)


class TorBridgeConfigRequest(BaseModel):
    enabled: bool = False
    bridge_mode: str = "snowflake"
    tor_executable: str = ""
    transport_executable: str = ""
    socks_host: str = "127.0.0.1"
    socks_port: int = Field(9050, ge=1, le=65535)
    bridge_lines: list[str] = []
    extra_torrc_lines: list[str] = []
    data_directory: str = ""


class MonitoringKeywordRow(BaseModel):
    keyword: str
    category: str
    weight: int
    enabled: bool = True
    match_mode: str = "contains"


class MonitoringKeywordsRequest(BaseModel):
    keywords: list[MonitoringKeywordRow]


class BotSendRequest(BaseModel):
    type: str = "digest"
    content: str = ""
    provider: str | None = None
    bot_id: str | None = None
    chat_id: str | None = None
    websocket_url: str | None = None
    webhook_url: str | None = None
    webhook_key: str | None = None
    secret: str | None = None
    dry_run: bool = False
    limit: int = 5


class BotConfigRequest(BaseModel):
    provider: str = "wechat_work_aibot"
    bot_id: str = ""
    chat_id: str = ""
    websocket_url: str = ""
    webhook_url: str = ""
    webhook_key: str = ""
    secret: str = ""


class DingTalkConfigRequest(BaseModel):
    webhook_url: str
    secret: str = ""


class DingTalkSendRequest(BaseModel):
    content: str
    title: str = "暗网威胁情报通知"
    dry_run: bool = False


class ExposureWatchTermRequest(BaseModel):
    term: str
    term_type: str
    weight: int = 10
    enabled: bool = True


class ExposureWatchlistRequest(BaseModel):
    id: int | None = None
    code_watchlist_id: int | None = Field(default=None, ge=1)
    name: str
    organization_name: str
    enabled: bool = True
    notes: str = ""
    source_families: list[str] = []
    file_types: list[str] = []
    page_limit: int = 4
    detail_fetch: bool = True
    source_policies: dict[str, dict[str, object]] = Field(default_factory=dict)
    terms: list[ExposureWatchTermRequest] = []


class PlatformSessionSaveRequest(BaseModel):
    account_label: str = ""


class ChanganAutoLoginConfigRequest(BaseModel):
    enabled: bool = True
    changan_username: str = Field(default="", max_length=256)
    changan_password: SecretStr = Field(default_factory=lambda: SecretStr(""), max_length=512)


class ChaojiyingConfigRequest(BaseModel):
    user: str = Field(default="", max_length=128)
    password: SecretStr = Field(default_factory=lambda: SecretStr(""), max_length=256)
    pass2: SecretStr = Field(default_factory=lambda: SecretStr(""), max_length=64)
    soft_id: str = Field(default="", max_length=64)


class RemoteBrowserActionRequest(BaseModel):
    action: str
    x: float | None = None
    y: float | None = None
    text: str = ""
    key: str = ""
    url: str = ""
    ms: int | None = None
    username: str = ""
    password: str = ""
    otp: str = ""


class ExposureScanRequest(BaseModel):
    max_candidates_per_term: int = 6
    source_families: list[str] = []
    file_types: list[str] = []
    page_limit: int | None = None
    detail_fetch: bool | None = None
    document_library_candidate_limit: int | None = Field(None, ge=1, le=200)


class DocumentExposureReviewRequest(BaseModel):
    status: str
    reviewer: str = ""
    note: str = ""


class DocumentExposureMonitoringContinuousStartRequest(BaseModel):
    interval_seconds: int = Field(default=3600, gt=0)
    watchlist_id: int = Field(..., gt=0)
    source_families: list[Literal["netdisk_aggregator", "document_library"]] | None = Field(default=None, min_length=1)
    file_types: list[str] | None = Field(default=None, min_length=1)
    detail_fetch: bool | None = None
    document_library_candidate_limit: int | None = Field(default=None, ge=1, le=200)


class DocumentExposureMonitoringContinuousStopRequest(BaseModel):
    watchlist_id: int = Field(..., gt=0)


class NetdiskMonitoringContinuousStartRequest(BaseModel):
    interval_seconds: int = 3600
    watchlist_id: int = Field(..., gt=0)


class NetdiskMonitoringContinuousStopRequest(BaseModel):
    watchlist_id: int = Field(..., gt=0)


class NetdiskSourceStateResetRequest(BaseModel):
    watchlist_id: int | None = None
    source_key: str = ""
    term: str = ""


class CodeWatchTermRequest(BaseModel):
    term: str
    term_type: str
    weight: int = 0
    enabled: bool = True


class CodeEnterpriseProfileRequest(BaseModel):
    official_names: list[str] = Field(default_factory=list)
    brand_aliases: list[str] = Field(default_factory=list)
    english_aliases: list[str] = Field(default_factory=list)
    root_domains: list[str] = Field(default_factory=list)
    trusted_subdomain_patterns: list[str] = Field(default_factory=list)
    internal_system_keywords: list[str] = Field(default_factory=list)
    negative_aliases: list[str] = Field(default_factory=list)
    short_alias_guard: list[str] = Field(default_factory=list)


class CodeWatchlistRequest(BaseModel):
    id: int | None = None
    name: str
    organization_name: str
    enabled: bool = True
    notes: str = ""
    platforms: list[str] = []
    file_extensions: list[str] = []
    search_page_limit: int = 0
    max_results_per_term: int = 0
    detail_fetch: bool = True
    enabled_rule_keys: list[str] = []
    terms: list[CodeWatchTermRequest] = []
    enterprise_profile: CodeEnterpriseProfileRequest = Field(default_factory=CodeEnterpriseProfileRequest)


class WatchlistNotificationProfileRequest(BaseModel):
    keywords: list[MonitoringKeywordRow] = Field(default_factory=list)
    wechat_enabled: bool = False
    dingtalk_enabled: bool = False


class WatchlistWeChatConfigRequest(BaseModel):
    bot_id: str
    secret: SecretStr
    websocket_url: str = ""


class WatchlistDingTalkConfigRequest(BaseModel):
    name: str = ""
    webhook_url: SecretStr
    secret: SecretStr = Field(default_factory=lambda: SecretStr(""))


class WatchlistNotificationTestRequest(BaseModel):
    content: str = ""


class CodeScanRequest(BaseModel):
    platforms: list[str] = []
    file_extensions: list[str] = []
    search_page_limit: int | None = None
    max_results_per_term: int | None = None
    detail_fetch: bool | None = None
    enabled_rule_keys: list[str] = []


class CodeMonitoringReviewRequest(BaseModel):
    status: str
    reviewer: str = ""
    note: str = ""


class CodeMonitoringContinuousStartRequest(BaseModel):
    interval_seconds: int = 3600
    watchlist_id: int = Field(..., gt=0)


class CodeMonitoringContinuousStopRequest(BaseModel):
    watchlist_id: int = Field(..., gt=0)


class SocialWatchlistRequest(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    aliases: list[str] = Field(min_length=1, max_length=8)
    risk_terms: list[str] = Field(min_length=1, max_length=12)
    queries: list[str] = Field(min_length=1, max_length=4)
    enabled: bool = True
    interval_minutes: int = Field(120, ge=60, le=1440)
    max_posts_per_platform: int = Field(8, ge=1, le=30)


class SocialReviewRequest(BaseModel):
    status: str
    evidence_url: str = ""
    note: str = ""


class GitHubAppConfigRequest(BaseModel):
    app_id: int = Field(..., gt=0)
    installation_id: int = Field(..., gt=0)
    private_key: SecretStr = Field(default_factory=lambda: SecretStr(""), max_length=65536)


@app.post("/api/jobs/run-site")
def run_site(payload: RunSiteRequest) -> dict:
    return dispatch_run_site(site_name=payload.site_name, force=payload.force)


@app.post("/api/jobs/run-all")
def run_all(payload: RunAllRequest) -> dict:
    return dispatch_run_all_enabled_sites_once(force=payload.force)


@app.post("/api/jobs/run-all-once")
def run_all_once(payload: RunAllRequest) -> dict:
    return dispatch_run_all_enabled_sites_once(force=payload.force)


@app.post("/api/jobs/run-all-continuous/start")
def run_all_continuous_start() -> dict:
    return start_continuous_dispatch()


@app.post("/api/jobs/run-all-continuous/stop")
def run_all_continuous_stop() -> dict:
    return stop_continuous_dispatch()


@app.get("/api/jobs/continuous-status")
def continuous_status() -> dict:
    return get_continuous_dispatch_status()


@app.get("/api/vulnerabilities/sync/status")
def vulnerability_sync_status() -> dict:
    return get_vulnerability_sync_status()


@app.post("/api/vulnerabilities/sync/run")
def vulnerability_sync_run(payload: VulnerabilitySyncRunRequest) -> dict:
    return dispatch_run_vulnerability_sync_once(limit=payload.limit)


@app.post("/api/vulnerabilities/sync/start")
def vulnerability_sync_start(payload: VulnerabilitySyncStartRequest) -> dict:
    return start_vulnerability_sync_dispatch(
        interval_seconds=payload.interval_seconds,
        limit=payload.limit,
    )


@app.post("/api/vulnerabilities/sync/stop")
def vulnerability_sync_stop() -> dict:
    return stop_vulnerability_sync_dispatch()


@app.get("/api/ransomware/sync/status")
def ransomware_sync_status() -> dict:
    return get_ransomware_sync_status()


@app.post("/api/ransomware/sync/run")
def ransomware_sync_run(payload: RansomwareSyncRunRequest) -> dict:
    return dispatch_run_ransomware_sync_once(limit=payload.limit)


@app.post("/api/ransomware/sync/start")
def ransomware_sync_start(payload: RansomwareSyncStartRequest) -> dict:
    return start_ransomware_sync_dispatch(
        interval_seconds=payload.interval_seconds,
        limit=payload.limit,
    )


@app.post("/api/ransomware/sync/stop")
def ransomware_sync_stop() -> dict:
    return stop_ransomware_sync_dispatch()


@app.get("/api/ransomware/config")
def ransomware_config() -> dict:
    return get_ransomware_live_config_status()


@app.post("/api/ransomware/config")
def ransomware_config_save(payload: RansomwareConfigRequest) -> dict:
    return set_ransomware_live_api_key(payload.api_key)


@app.get("/api/tor-bridge/status")
def tor_bridge_status() -> dict:
    return get_tor_bridge_status()


@app.post("/api/tor-bridge/config")
def tor_bridge_config_save(payload: TorBridgeConfigRequest) -> dict:
    try:
        status = save_tor_bridge_settings(payload.model_dump())
        write_torrc()
        return status
    except (RuntimeError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/tor-bridge/start")
def tor_bridge_start() -> dict:
    try:
        return start_tor_bridge()
    except RuntimeError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/tor-bridge/stop")
def tor_bridge_stop() -> dict:
    return stop_tor_bridge()


@app.post("/api/sites/{site_name}/enabled")
def set_site_enabled(site_name: str, payload: SetSiteEnabledRequest) -> dict:
    return update_site_enabled(site_name=site_name, enabled=payload.enabled)


@app.post("/api/sites/{site_name}/probe")
def probe_site(site_name: str) -> dict:
    try:
        return probe_site_connectivity(site_name)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.get("/api/sites/cookies")
def list_site_cookies() -> dict:
    return {"sites": list_cookie_capable_sites()}


@app.get("/api/collector/logins")
def collector_login_status(request: Request) -> dict:
    """Per-site login health: which sources have credentials and a live session."""
    _require_collector_access(request)
    from darkweb_collector.login_broker import status_all

    return {"items": status_all()}


@app.get("/api/collector/logins/schedule")
def collector_login_schedule(request: Request) -> dict:
    """When each site's session will be renewed, and why it is due (or not)."""
    _require_collector_access(request)
    from darkweb_collector.session_refresh import cycle_status, poll_seconds, refresh_after_seconds, schedule

    return {
        "items": schedule(),
        "cycle": cycle_status(),
        "refresh_after_seconds": refresh_after_seconds(),
        "poll_seconds": poll_seconds(),
    }


@app.post("/api/collector/logins/schedule/refresh")
def collector_login_schedule_refresh(request: Request) -> dict:
    """Start one renewal cycle in the background; the page polls for the result."""
    _require_collector_access(request)
    from darkweb_collector.session_refresh import trigger_cycle

    return {"started": trigger_cycle()}


@app.post("/api/collector/logins/{site_name}/credentials")
def collector_login_save_credentials(request: Request, site_name: str, payload: dict = Body(...)) -> dict:
    """Store the account used by the broker for one site.

    Operators otherwise have to shell into the host to run the CLI; this keeps
    onboarding inside the console page.  The password is encrypted with DPAPI on
    Windows before it touches the disk.
    """
    _require_collector_access(request)
    from darkweb_collector.login_broker import save_credentials

    username = str(payload.get("username") or "").strip()
    password = str(payload.get("password") or "")
    if not username or not password:
        raise HTTPException(status_code=400, detail="账号和密码都不能为空")
    try:
        save_credentials(
            site_name,
            username=username,
            password=password,
            login_url=str(payload.get("login_url") or "").strip(),
            engine=str(payload.get("engine") or "").strip(),
            probe_url=str(payload.get("probe_url") or "").strip(),
            notes=str(payload.get("notes") or "").strip(),
        )
    except Exception as exc:  # pragma: no cover - defensive for filesystem errors
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"site_name": site_name, "saved": True}


@app.post("/api/collector/logins/{site_name}/refresh")
def collector_login_refresh(request: Request, site_name: str) -> dict:
    """Start a login for this site and return immediately.

    The browser flow takes 10-75 seconds; holding the HTTP request open made the
    console look frozen (every control disabled) and timed out in the proxy.  The
    status endpoint reports ``busy`` until the worker finishes.
    """
    _require_collector_access(request)
    from darkweb_collector.login_broker import load_credentials, start_login

    try:
        credentials = load_credentials(site_name)
    except Exception:  # pragma: no cover - defensive
        credentials = None
    if credentials is None:
        raise HTTPException(status_code=404, detail="该站点还没有保存账号")
    if not start_login(site_name):
        raise HTTPException(status_code=409, detail="该站点正在登录，请稍候")
    return {"site_name": site_name, "started": True}


@app.post("/api/collector/logins/refresh")
def collector_logins_refresh_all(request: Request) -> dict:
    """Start a login for every site that has credentials."""
    _require_collector_access(request)
    from darkweb_collector.login_broker import start_login_all

    queued = start_login_all()
    return {"queued": queued, "count": len(queued)}


@app.post("/api/collector/logins/{site_name}/state")
def collector_login_import_state(request: Request, site_name: str, payload: dict = Body(...)) -> dict:
    """Adopt a session captured by a real browser login (see tools/capture_session.py)."""
    _require_collector_access(request)
    from darkweb_collector.login_broker import import_session_state

    try:
        report = import_session_state(site_name, payload)
    except Exception as exc:  # pragma: no cover - defensive for malformed uploads
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return report.as_dict()


@app.get("/api/collector/bridge")
def collector_bridge_describe(request: Request) -> dict:
    """Report whether the interactive Edge bridge can run on this host."""
    _require_collector_access(request)
    from darkweb_collector import edge_bridge

    return {"environment": edge_bridge.describe(), "sessions": edge_bridge.status_all()}


@app.post("/api/collector/logins/{site_name}/bridge")
def collector_login_bridge_start(
    request: Request, site_name: str, payload: dict | None = Body(None)
) -> dict:
    """Open the real Edge in the interactive session so a human can sign in."""
    _require_collector_access(request)
    from darkweb_collector import edge_bridge

    ok, reason = edge_bridge.available()
    if not ok:
        raise HTTPException(status_code=409, detail=f"交互式登录桥不可用：{reason}")
    url = str((payload or {}).get("url") or "")
    try:
        return edge_bridge.start(site_name, url=url)
    except Exception as exc:  # pragma: no cover - host specific
        raise HTTPException(status_code=500, detail=str(exc)) from exc


@app.get("/api/collector/logins/{site_name}/bridge")
def collector_login_bridge_status(request: Request, site_name: str) -> dict:
    _require_collector_access(request)
    from darkweb_collector import edge_bridge

    return edge_bridge.status(site_name)


@app.post("/api/collector/logins/{site_name}/bridge/close")
def collector_login_bridge_close(request: Request, site_name: str) -> dict:
    _require_collector_access(request)
    from darkweb_collector import edge_bridge

    return edge_bridge.close(site_name)


@app.post("/api/collector/logins/{site_name}/bridge/capture")
def collector_login_bridge_capture(request: Request, site_name: str) -> dict:
    """Grab the session from an Edge window that is already open (e.g. after a timeout)."""
    _require_collector_access(request)
    from darkweb_collector import edge_bridge

    return edge_bridge.capture(site_name)


@app.get("/api/sites/{site_name}/cookie")
def get_site_cookie(site_name: str) -> dict:
    try:
        return get_session_cookie_status(site_name)
    except Exception as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.post("/api/sites/{site_name}/cookie")
def save_site_cookie(site_name: str, payload: SessionCookieRequest) -> dict:
    try:
        return set_session_cookie(site_name=site_name, cookie_value=payload.cookie)
    except RuntimeError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.delete("/api/sites/{site_name}/cookie")
def delete_site_cookie(site_name: str) -> dict:
    try:
        return clear_session_cookie(site_name)
    except Exception as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.get("/api/monitoring/keywords")
def monitoring_keywords() -> list[dict]:
    _reload_api_modules()
    return monitoring_rules_module.get_monitoring_keywords()


@app.post("/api/monitoring/keywords")
def update_monitoring_keywords(payload: MonitoringKeywordsRequest) -> list[dict]:
    _reload_api_modules()
    return monitoring_rules_module.save_monitoring_keywords([item.model_dump() for item in payload.keywords])


@app.get("/api/analysis/monitoring-status")
def monitoring_status() -> dict:
    _reload_api_modules()
    return monitoring_rules_module.build_monitoring_status()


@app.get("/api/monitoring/keyword-notifications")
def monitoring_keyword_notifications() -> list[dict]:
    with get_db_connection() as connection:
        return list_monitoring_keyword_notifications(connection)


@app.get("/api/bot/status")
def bot_status() -> dict:
    return bot_config_status()


@app.get("/api/dingtalk/status")
def dingtalk_status() -> dict:
    try:
        return dingtalk_config_status()
    except DingTalkBotError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/api/platform-sessions")
def platform_sessions(module: str | None = None) -> list[dict]:
    return build_platform_session_payloads(module=module, manageable_only=True)


@app.get("/api/platform-sessions/changan/auto-login")
def get_changan_auto_login_config() -> dict:
    return changan_auto_login_config_status()


@app.get("/api/captcha-providers/chaojiying")
def get_chaojiying_config() -> dict:
    return chaojiying_config_status()


@app.put("/api/captcha-providers/chaojiying")
def configure_chaojiying(payload: ChaojiyingConfigRequest) -> dict:
    try:
        return save_chaojiying_config(
            user=payload.user,
            password=payload.password.get_secret_value(),
            pass2=payload.pass2.get_secret_value(),
            soft_id=payload.soft_id,
        )
    except ChaojiyingConfigError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.delete("/api/captcha-providers/chaojiying")
def remove_chaojiying_config() -> dict:
    try:
        return delete_chaojiying_config()
    except ChaojiyingConfigError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@app.put("/api/platform-sessions/changan/auto-login")
def configure_changan_auto_login(payload: ChanganAutoLoginConfigRequest) -> dict:
    try:
        return save_changan_auto_login_config(
            enabled=payload.enabled,
            changan_username=payload.changan_username,
            changan_password=payload.changan_password.get_secret_value(),
        )
    except ChanganAutoLoginConfigError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/platform-sessions/changan/auto-login/test")
def test_changan_auto_login() -> dict:
    try:
        return test_changan_auto_login_config(get_site_config("changan"))
    except ChanganAutoLoginConfigError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except ChanganAutoLoginTestError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.delete("/api/platform-sessions/changan/auto-login")
def remove_changan_auto_login_config() -> dict:
    try:
        return delete_changan_auto_login_config()
    except ChanganAutoLoginConfigError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@app.get("/api/exposure-platforms")
def exposure_platforms(module: str | None = None) -> list[dict]:
    rows = []
    for platform in list_exposure_platforms(module=module):
        row = {
            "platform": platform.key,
            "label": platform.label,
            "module": platform.module,
            "platform_type": platform.platform_type,
            "homepage_url": platform.homepage_url,
            "login_url": platform.login_url,
            "domains": list(platform.domains),
            "requires_login": platform.requires_login,
            "discovery_only": platform.discovery_only,
        }
        if platform.platform_type == "netdisk_search":
            row.update(netdisk_source_policy(platform.key))
        rows.append(row)
    return rows


@app.post("/api/platform-sessions/auto-detect")
def platform_sessions_auto_detect(module: str | None = None) -> list[dict]:
    return auto_detect_platform_sessions(module=module)


@app.post("/api/platform-sessions/{platform}/launch-login")
def platform_session_launch(platform: str) -> dict:
    try:
        return launch_platform_login(platform)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.post("/api/platform-sessions/{platform}/remote-login/start")
def platform_session_remote_login_start(platform: str) -> dict:
    try:
        return start_remote_browser_login(platform)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc


@app.get("/api/platform-sessions/remote-login/{session_id}")
def platform_session_remote_login_state(session_id: str) -> dict:
    try:
        return get_remote_browser_state(session_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.websocket("/api/platform-sessions/remote-login/{session_id}/rfb")
async def platform_session_remote_login_rfb(websocket: WebSocket, session_id: str) -> None:
    await proxy_remote_browser_rfb(session_id, websocket)


@app.websocket("/api/platform-sessions/remote-login/{session_id}/stream")
async def platform_session_remote_login_stream(websocket: WebSocket, session_id: str) -> None:
    await proxy_remote_browser_stream(session_id, websocket)


@app.post("/api/platform-sessions/remote-login/{session_id}/control")
def platform_session_remote_login_control(session_id: str, payload: RemoteBrowserActionRequest) -> dict:
    try:
        return control_remote_browser(
            session_id,
            payload.action,
            {
                "x": payload.x,
                "y": payload.y,
                "text": payload.text,
                "key": payload.key,
                "url": payload.url,
                "ms": payload.ms,
                "username": payload.username,
                "password": payload.password,
                "otp": payload.otp,
            },
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc


@app.post("/api/platform-sessions/remote-login/{session_id}/finish")
def platform_session_remote_login_finish(session_id: str, payload: PlatformSessionSaveRequest) -> dict:
    try:
        return finish_remote_browser_login(session_id, account_label=payload.account_label)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.delete("/api/platform-sessions/remote-login/{session_id}")
def platform_session_remote_login_close(session_id: str) -> dict:
    try:
        return close_remote_browser_login(session_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.post("/api/platform-sessions/{platform}/save")
def platform_session_save(platform: str, payload: PlatformSessionSaveRequest) -> dict:
    try:
        return save_platform_session(platform, account_label=payload.account_label)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.post("/api/platform-sessions/{platform}/verify")
def platform_session_verify(platform: str) -> dict:
    try:
        return verify_platform_session(platform)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.delete("/api/platform-sessions/{platform}")
def platform_session_delete(platform: str) -> dict:
    try:
        return remove_platform_session(platform)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.get("/api/exposure-watchlists")
def exposure_watchlists() -> list[dict]:
    return list_watchlists_payload()


@app.post("/api/exposure-watchlists")
def save_exposure_watchlist(payload: ExposureWatchlistRequest) -> dict:
    try:
        return save_watchlist_payload(payload.model_dump())
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.delete("/api/exposure-watchlists/{watchlist_id}")
def delete_exposure_watchlist_route(watchlist_id: int) -> dict:
    try:
        return delete_watchlist_payload(watchlist_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.post("/api/platform-sessions/{platform}/adaptive-login/start")
def platform_session_adaptive_login_start(platform: str) -> dict:
    fallback_reason = "interactive desktop browser is unavailable"
    if chaojiying_configured():
        fallback_reason = "Chaojiying captcha recognition is configured"
    elif visible_platform_login_available():
        try:
            return launch_platform_login(platform)
        except Exception as exc:
            fallback_reason = str(exc) or "visible browser startup failed"
    try:
        payload = start_remote_browser_login(platform)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc
    return {
        **payload,
        "mode": "embedded_browser",
        "fallback_reason": fallback_reason,
    }


@app.post("/api/exposure-watchlists/{watchlist_id}/scan")
def exposure_watchlist_scan(watchlist_id: int, payload: ExposureScanRequest) -> dict:
    try:
        return scan_watchlist_once(
            watchlist_id,
            max_candidates_per_term=payload.max_candidates_per_term,
            source_families=payload.source_families,
            file_types=payload.file_types,
            page_limit=payload.page_limit,
            detail_fetch=payload.detail_fetch,
            document_library_candidate_limit=payload.document_library_candidate_limit,
        )
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.get("/api/exposure-scans")
def exposure_scans(watchlist_id: int | None = None, limit: int = 50) -> list[dict]:
    return list_exposure_scan_runs_payload(watchlist_id=watchlist_id, limit=limit)


@app.get("/api/document-exposures")
def document_exposures(
    watchlist_id: int | None = None,
    review_status: str | None = None,
    platform: str | None = None,
    access_state: str | None = None,
    source_family: str | None = None,
    limit: int = 200,
) -> list[dict]:
    return list_document_exposures_payload(
        watchlist_id=watchlist_id,
        review_status=review_status,
        platform=platform,
        access_state=access_state,
        source_family=source_family,
        limit=limit,
    )


@app.get("/api/document-exposures/summary")
def document_exposure_summary(source_family: str | None = None) -> dict:
    return build_document_exposure_summary(source_family=source_family)


@app.get("/api/document-exposures/page")
def document_exposures_page(
    watchlist_id: int | None = None,
    review_status: str | None = None,
    platform: str | None = None,
    access_state: str | None = None,
    source_family: str | None = None,
    severity: str | None = None,
    recent_hours: int | None = None,
    query: str | None = None,
    offset: int = 0,
    limit: int = 20,
) -> dict:
    return list_document_exposures_page_payload(
        watchlist_id=watchlist_id,
        review_status=review_status,
        platform=platform,
        access_state=access_state,
        source_family=source_family,
        severity=severity,
        recent_hours=recent_hours,
        query=query,
        offset=offset,
        limit=limit,
    )


@app.get("/api/document-exposures/netdisk/source-states")
def netdisk_source_states(watchlist_id: int | None = None) -> list[dict]:
    return list_netdisk_source_states_payload(watchlist_id=watchlist_id)


@app.get("/api/document-exposures/netdisk/source-health")
def netdisk_source_health(source_family: str | None = None) -> list[dict]:
    return list_netdisk_source_health_payload(source_family=source_family)


@app.post("/api/document-exposures/netdisk/source-states/reset")
def netdisk_source_states_reset(payload: NetdiskSourceStateResetRequest) -> dict:
    return reset_netdisk_source_states_payload(payload.model_dump())


@app.get("/api/document-exposures/continuous-status")
def document_exposure_monitoring_continuous_status(watchlist_id: int | None = Query(default=None, gt=0)) -> dict:
    return get_document_exposure_monitoring_continuous_status(watchlist_id=watchlist_id)


@app.post("/api/document-exposures/continuous/start")
def document_exposure_monitoring_continuous_start(payload: DocumentExposureMonitoringContinuousStartRequest) -> dict:
    try:
        return start_document_exposure_monitoring_dispatch(
            interval_seconds=payload.interval_seconds,
            watchlist_id=payload.watchlist_id,
            source_families=payload.source_families,
            file_types=payload.file_types,
            detail_fetch=payload.detail_fetch,
            document_library_candidate_limit=payload.document_library_candidate_limit,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/document-exposures/continuous/stop")
def document_exposure_monitoring_continuous_stop(payload: DocumentExposureMonitoringContinuousStopRequest) -> dict:
    try:
        return stop_document_exposure_monitoring_dispatch(watchlist_id=payload.watchlist_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/api/document-exposures/netdisk/continuous-status")
def netdisk_monitoring_continuous_status(watchlist_id: int | None = None) -> dict:
    return get_netdisk_monitoring_continuous_status(watchlist_id=watchlist_id)


@app.post("/api/document-exposures/netdisk/continuous/run")
def netdisk_monitoring_continuous_run() -> dict:
    return dispatch_run_netdisk_monitoring_once()


@app.post("/api/document-exposures/netdisk/continuous/start")
def netdisk_monitoring_continuous_start(payload: NetdiskMonitoringContinuousStartRequest) -> dict:
    try:
        return start_netdisk_monitoring_dispatch(
            interval_seconds=payload.interval_seconds,
            watchlist_id=payload.watchlist_id,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/document-exposures/netdisk/continuous/stop")
def netdisk_monitoring_continuous_stop(payload: NetdiskMonitoringContinuousStopRequest) -> dict:
    try:
        return stop_netdisk_monitoring_dispatch(watchlist_id=payload.watchlist_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/api/document-exposures/{hit_id}")
def document_exposure_detail(hit_id: int) -> dict:
    payload = build_document_exposure_detail(hit_id)
    if payload is None:
        raise HTTPException(status_code=404, detail="document exposure not found")
    return payload


@app.post("/api/document-exposures/{hit_id}/review")
def document_exposure_review(hit_id: int, payload: DocumentExposureReviewRequest) -> dict:
    try:
        return add_document_exposure_review(
            hit_id,
            status=payload.status,
            reviewer=payload.reviewer,
            note=payload.note,
        )
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.get("/api/code-monitoring/summary")
def code_monitoring_summary() -> dict:
    return build_code_monitoring_summary()


@app.get("/api/code-monitoring/github-app")
def get_code_monitoring_github_app() -> dict:
    return github_app_config_status()


@app.put("/api/code-monitoring/github-app")
def configure_code_monitoring_github_app(payload: GitHubAppConfigRequest) -> dict:
    try:
        return save_github_app_config(
            app_id=payload.app_id,
            installation_id=payload.installation_id,
            private_key=payload.private_key.get_secret_value(),
        )
    except GitHubAppConfigError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except GitHubAppConnectionError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc


@app.delete("/api/code-monitoring/github-app")
def remove_code_monitoring_github_app() -> dict:
    try:
        return delete_github_app_config()
    except GitHubAppConfigError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@app.get("/api/code-monitoring/watchlists")
def code_monitoring_watchlists() -> list[dict]:
    return list_code_watchlists_payload()


@app.post("/api/code-monitoring/watchlists")
def save_code_monitoring_watchlist(payload: CodeWatchlistRequest) -> dict:
    return save_code_watchlist_payload(payload.model_dump())


@app.delete("/api/code-monitoring/watchlists/{watchlist_id}")
def delete_code_monitoring_watchlist(watchlist_id: int) -> dict:
    try:
        return delete_code_watchlist_payload(watchlist_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.get("/api/code-monitoring/watchlists/{watchlist_id}/notifications")
def code_monitoring_watchlist_notifications(watchlist_id: int) -> dict:
    try:
        return get_watchlist_notification_profile(watchlist_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.put("/api/code-monitoring/watchlists/{watchlist_id}/notifications")
def update_code_monitoring_watchlist_notifications(
    watchlist_id: int,
    payload: WatchlistNotificationProfileRequest,
) -> dict:
    try:
        return save_watchlist_notification_profile(
            watchlist_id,
            keywords=[item.model_dump() for item in payload.keywords],
            wechat_enabled=payload.wechat_enabled,
            dingtalk_enabled=payload.dingtalk_enabled,
        )
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.put("/api/code-monitoring/watchlists/{watchlist_id}/notifications/wechat")
def update_code_monitoring_watchlist_wechat(
    watchlist_id: int,
    payload: WatchlistWeChatConfigRequest,
) -> dict:
    try:
        return set_watchlist_wechat_config(
            watchlist_id,
            bot_id=payload.bot_id,
            secret=payload.secret.get_secret_value(),
            websocket_url=payload.websocket_url,
        )
    except (ValueError, BotAssistantError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.delete("/api/code-monitoring/watchlists/{watchlist_id}/notifications/wechat")
def remove_code_monitoring_watchlist_wechat(watchlist_id: int) -> dict:
    try:
        return delete_watchlist_wechat_config(watchlist_id)
    except (ValueError, BotAssistantError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.put("/api/code-monitoring/watchlists/{watchlist_id}/notifications/dingtalk")
def update_code_monitoring_watchlist_dingtalk(
    watchlist_id: int,
    payload: WatchlistDingTalkConfigRequest,
) -> dict:
    try:
        return set_watchlist_dingtalk_config(
            watchlist_id,
            name=payload.name,
            webhook_url=payload.webhook_url.get_secret_value(),
            secret=payload.secret.get_secret_value(),
        )
    except (ValueError, DingTalkBotError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.delete("/api/code-monitoring/watchlists/{watchlist_id}/notifications/dingtalk")
def remove_code_monitoring_watchlist_dingtalk(watchlist_id: int) -> dict:
    try:
        return delete_watchlist_dingtalk_config(watchlist_id)
    except (ValueError, DingTalkBotError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.delete("/api/code-monitoring/watchlists/{watchlist_id}/notifications/dingtalk/{endpoint_id}")
def remove_code_monitoring_watchlist_dingtalk_endpoint(watchlist_id: int, endpoint_id: str) -> dict:
    try:
        return delete_watchlist_dingtalk_endpoint(watchlist_id, endpoint_id)
    except (ValueError, DingTalkBotError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/code-monitoring/watchlists/{watchlist_id}/notifications/{channel}/test")
def test_code_monitoring_watchlist_notification(
    watchlist_id: int,
    channel: str,
    payload: WatchlistNotificationTestRequest,
) -> dict:
    content = payload.content.strip() or f"### 玄鉴威胁情报平台\n> 监测对象 {watchlist_id} 通知测试"
    try:
        return send_watchlist_test(watchlist_id, channel, content)
    except (ValueError, BotAssistantError, DingTalkBotError) as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc


@app.post("/api/code-monitoring/watchlists/{watchlist_id}/notifications/dingtalk/{endpoint_id}/test")
def test_code_monitoring_watchlist_dingtalk_endpoint(
    watchlist_id: int,
    endpoint_id: str,
    payload: WatchlistNotificationTestRequest,
) -> dict:
    content = payload.content.strip() or f"### 玄鉴威胁情报平台\n> 监测对象 {watchlist_id} 钉钉通知测试"
    try:
        return send_watchlist_test(watchlist_id, "dingtalk", content, endpoint_id=endpoint_id)
    except (ValueError, DingTalkBotError) as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc


@app.post("/api/code-monitoring/watchlists/{watchlist_id}/scan")
def code_monitoring_watchlist_scan(watchlist_id: int, payload: CodeScanRequest) -> dict:
    try:
        return scan_code_watchlist_once(
            watchlist_id,
            platforms=payload.platforms,
            file_extensions=payload.file_extensions,
            search_page_limit=payload.search_page_limit,
            max_results_per_term=payload.max_results_per_term,
            detail_fetch=payload.detail_fetch,
            enabled_rule_keys=payload.enabled_rule_keys,
        )
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.get("/api/code-monitoring/scans")
def code_monitoring_scans(watchlist_id: int | None = None, limit: int = 50) -> list[dict]:
    return list_code_scan_runs_payload(watchlist_id=watchlist_id, limit=limit)


@app.get("/api/code-monitoring/continuous-status")
def code_monitoring_continuous_status(watchlist_id: int | None = None) -> dict:
    return get_code_monitoring_continuous_status(watchlist_id=watchlist_id)


@app.post("/api/code-monitoring/continuous/run")
def code_monitoring_continuous_run() -> dict:
    return dispatch_run_code_monitoring_once()


@app.post("/api/code-monitoring/continuous/start")
def code_monitoring_continuous_start(payload: CodeMonitoringContinuousStartRequest) -> dict:
    try:
        return start_code_monitoring_dispatch(
            interval_seconds=payload.interval_seconds,
            watchlist_id=payload.watchlist_id,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/code-monitoring/continuous/stop")
def code_monitoring_continuous_stop(payload: CodeMonitoringContinuousStopRequest) -> dict:
    try:
        return stop_code_monitoring_dispatch(watchlist_id=payload.watchlist_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/api/code-monitoring/hits")
def code_monitoring_hits(
    watchlist_id: int | None = None,
    review_status: str | None = None,
    platform: str | None = None,
    sensitive_type: str | None = None,
    include_suppressed: bool = False,
    limit: int = 200,
) -> list[dict]:
    return list_code_hits_payload(
        watchlist_id=watchlist_id,
        review_status=review_status,
        platform=platform,
        sensitive_type=sensitive_type,
        include_suppressed=include_suppressed,
        limit=limit,
    )


@app.get("/api/code-monitoring/hits/page")
def code_monitoring_hits_page(
    query: str = "",
    watchlist_id: int | None = None,
    platform: str = "",
    severity: str = "",
    result_layer: str = "",
    bucket: str = "all",
    seen_after: str = "",
    seen_before: str = "",
    recent_hours: int | None = None,
    offset: int = 0,
    limit: int = 50,
) -> dict:
    try:
        return search_code_hits_page(
            query=query,
            watchlist_id=watchlist_id,
            platform=platform,
            severity=severity,
            result_layer=result_layer,
            bucket=bucket,
            seen_after=seen_after,
            seen_before=seen_before,
            recent_hours=recent_hours,
            offset=offset,
            limit=limit,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/api/code-monitoring/hits/export")
def code_monitoring_hits_export(
    query: str = "",
    watchlist_id: int | None = None,
    platform: str = "",
    severity: str = "",
    result_layer: str = "",
    bucket: str = "all",
    seen_after: str = "",
    seen_before: str = "",
    recent_hours: int | None = None,
) -> dict:
    try:
        return search_code_hits_page(
            query=query,
            watchlist_id=watchlist_id,
            platform=platform,
            severity=severity,
            result_layer=result_layer,
            bucket=bucket,
            seen_after=seen_after,
            seen_before=seen_before,
            recent_hours=recent_hours,
            offset=0,
            limit=None,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/api/code-monitoring/hits/{hit_id}")
def code_monitoring_hit_detail(hit_id: int) -> dict:
    payload = build_code_hit_detail(hit_id)
    if payload is None:
        raise HTTPException(status_code=404, detail="code monitoring hit not found")
    return payload


@app.post("/api/code-monitoring/hits/{hit_id}/review")
def code_monitoring_review(hit_id: int, payload: CodeMonitoringReviewRequest) -> dict:
    try:
        return add_code_monitoring_review(
            hit_id,
            status=payload.status,
            reviewer=payload.reviewer,
            note=payload.note,
        )
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.post("/api/bot/config")
def save_bot_config(payload: BotConfigRequest) -> dict:
    try:
        status = set_bot_config(
            provider=payload.provider,
            bot_id=payload.bot_id,
            chat_id=payload.chat_id,
            websocket_url=payload.websocket_url,
            webhook_url=payload.webhook_url,
            webhook_key=payload.webhook_key,
            secret=payload.secret,
        )
    except BotAssistantError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return status


@app.delete("/api/bot/config")
def remove_bot_config() -> dict:
    try:
        return delete_bot_config()
    except BotAssistantError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/bot/send")
def send_bot(payload: BotSendRequest) -> dict:
    config = load_bot_config(
        provider=payload.provider,
        bot_id=payload.bot_id,
        chat_id=payload.chat_id,
        websocket_url=payload.websocket_url,
        webhook_url=payload.webhook_url,
        webhook_key=payload.webhook_key,
        secret=payload.secret,
        dry_run=payload.dry_run,
    )
    try:
        if payload.type == "digest":
            intelligence_payload = _reload_api_modules().build_intelligence_payload()
            return send_intelligence_digest(intelligence_payload, config=config, limit=payload.limit)
        if payload.type == "text":
            if not payload.content:
                raise HTTPException(status_code=400, detail="content is required for text messages")
            return post_bot_payload(build_text_payload(payload.content), config)
        if payload.type == "markdown":
            if not payload.content:
                raise HTTPException(status_code=400, detail="content is required for markdown messages")
            return post_bot_payload(build_markdown_payload(payload.content), config)
    except BotAssistantError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    raise HTTPException(status_code=400, detail="type must be one of: digest, text, markdown")


@app.post("/api/dingtalk/config")
def save_dingtalk_config(payload: DingTalkConfigRequest) -> dict:
    try:
        status = set_dingtalk_config(webhook_url=payload.webhook_url, secret=payload.secret)
    except DingTalkBotError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return status


@app.delete("/api/dingtalk/config")
def remove_dingtalk_config() -> dict:
    try:
        return delete_dingtalk_config()
    except DingTalkBotError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/dingtalk/send")
def send_dingtalk(payload: DingTalkSendRequest) -> dict:
    if not payload.content.strip():
        raise HTTPException(status_code=400, detail="content is required")
    try:
        config = load_dingtalk_config(dry_run=payload.dry_run)
        return post_dingtalk_markdown(payload.content, config=config, title=payload.title)
    except DingTalkBotError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc


@app.get("/api/social-monitoring/status")
def social_monitoring_status(request: Request) -> dict:
    _require_social_access(request)
    return {
        "platforms": ["x", "facebook"],
        "mode": "public_search_index",
        "coverage_limited": True,
        "message": "仅发现公开搜索引擎已收录的帖子；Facebook 可能只能读取公开元数据，不能保证实时或全量。",
        "sources": [
            {"key": key, "platform": platform, "url": f"https://cse.google.com/cse?cx={engine_id}"}
            for platform, engines in SOCIAL_ENGINES.items()
            for key, engine_id in engines
        ],
    }


@app.get("/api/social-monitoring/watchlists")
def social_monitoring_watchlists(request: Request) -> list[dict]:
    _require_social_access(request)
    return list_social_watchlists()


@app.post("/api/social-monitoring/watchlists", status_code=201)
def create_social_monitoring_watchlist(request: Request, payload: SocialWatchlistRequest) -> dict:
    _require_social_access(request, admin=True)
    try:
        return save_social_watchlist(payload.model_dump())
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.put("/api/social-monitoring/watchlists/{watchlist_id}")
def update_social_monitoring_watchlist(request: Request, watchlist_id: str, payload: SocialWatchlistRequest) -> dict:
    _require_social_access(request, admin=True)
    try:
        return save_social_watchlist(payload.model_dump(), watchlist_id)
    except ValueError as exc:
        raise HTTPException(status_code=404 if str(exc) == "watchlist not found" else 400, detail=str(exc)) from exc


@app.post("/api/social-monitoring/watchlists/{watchlist_id}/scan", status_code=202)
def run_social_monitoring_watchlist(request: Request, watchlist_id: str) -> dict:
    _require_social_access(request, admin=True)
    try:
        return start_social_scan(watchlist_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@app.get("/api/social-monitoring/watchlists/{watchlist_id}/hits")
def social_monitoring_hits(request: Request, watchlist_id: str, limit: int = Query(100, ge=1, le=500)) -> list[dict]:
    _require_social_access(request)
    if not get_social_watchlist(watchlist_id):
        raise HTTPException(status_code=404, detail="watchlist not found")
    return list_social_hits(watchlist_id, limit=limit)


@app.get("/api/social-monitoring/watchlists/{watchlist_id}/scans")
def social_monitoring_scans(request: Request, watchlist_id: str, limit: int = Query(30, ge=1, le=100)) -> list[dict]:
    _require_social_access(request)
    if not get_social_watchlist(watchlist_id):
        raise HTTPException(status_code=404, detail="watchlist not found")
    return list_social_scans(watchlist_id, limit=limit)


@app.get("/api/social-monitoring/hits/{hit_id}/preview")
def social_monitoring_preview(request: Request, hit_id: str, response: Response) -> dict:
    _require_social_access(request)
    response.headers["Cache-Control"] = "no-store"
    try:
        return get_social_preview(hit_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.post("/api/social-monitoring/hits/{hit_id}/review")
def social_monitoring_review(request: Request, hit_id: str, payload: SocialReviewRequest) -> dict:
    user = _require_social_access(request)
    if not get_social_hit(hit_id):
        raise HTTPException(status_code=404, detail="hit not found")
    try:
        return review_social_hit(hit_id, payload.status, payload.evidence_url, payload.note,
                                 str(user.get("username") or ""))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
