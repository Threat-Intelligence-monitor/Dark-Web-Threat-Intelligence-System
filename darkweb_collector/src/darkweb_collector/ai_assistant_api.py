from typing import Literal
from uuid import UUID

from fastapi import APIRouter, HTTPException, Query, Request, Response
from pydantic import BaseModel, Field

from darkweb_collector import ai_assistant, ai_evidence, ai_providers, ai_store
from darkweb_collector.ai_provider_api import require_ai_user
from darkweb_collector.ai_provider_settings import NATIVE_WEB_PROVIDERS, RESEARCH_LIMITS, describe_settings


router = APIRouter(prefix="/api/ai-assistant", tags=["AI 情报问答"])


class Question(BaseModel):
    question: str = Field(min_length=1, max_length=2000)
    conversation_id: UUID | None = None
    request_id: UUID
    web_depth: Literal["standard", "deep"] = "standard"
    web_provider: str | None = Field(None, max_length=32)
    deep_search_query_limit: int | None = Field(None, ge=1, le=32, strict=True)
    deep_search_document_limit: int | None = Field(None, ge=0, le=20, strict=True)


def _call(function, *args, **options):
    try:
        return function(*args, **options)
    except ai_store.AssistantError as exc:
        raise HTTPException(status_code=exc.status, detail=str(exc)) from exc
    except ai_providers.ProviderError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc


def _user(request, response):
    response.headers["Cache-Control"] = "no-store"
    return require_ai_user(request)


@router.post("/ask", status_code=202)
def ask(body: Question, request: Request, response: Response):
    user = _user(request, response)
    if body.web_provider is not None and body.web_provider != "exa" and body.web_provider not in NATIVE_WEB_PROVIDERS:
        raise HTTPException(status_code=422, detail="不支持的联网服务商")
    question = ai_evidence.sanitized(body.question, 2000)
    if not question:
        raise HTTPException(status_code=422, detail="请输入问题")
    settings = _call(describe_settings)
    provider = settings["web_provider"] if settings["web_configured"] else None
    limits = {k: min(settings[k], getattr(body, k) if getattr(body, k) is not None else settings[k]) for k in RESEARCH_LIMITS}
    result = _call(ai_store.enqueue, user, question, str(body.conversation_id) if body.conversation_id else None,
                   str(body.request_id), configured=settings["model_configured"], web_depth=body.web_depth,
                   native_provider=provider,
                   expected_provider=body.web_provider, research_limits=limits if body.web_depth == "deep" else None)
    ai_assistant.start_worker()
    return result


@router.get("/conversations")
def conversations(request: Request, response: Response, limit: int = Query(50, ge=1, le=100),
                  offset: int = Query(0, ge=0)):
    return {"items": _call(ai_store.list_chats, _user(request, response), limit, offset)}


@router.get("/conversations/{chat_id}")
def conversation(chat_id: UUID, request: Request, response: Response):
    return _call(ai_store.read_chat, str(chat_id), _user(request, response))


@router.get("/runs/{run_id}")
def run(run_id: UUID, request: Request, response: Response):
    return _call(ai_store.read_run, str(run_id), _user(request, response))


@router.post("/runs/{run_id}/cancel")
def cancel(run_id: UUID, request: Request, response: Response):
    return _call(ai_store.cancel, str(run_id), _user(request, response))


@router.post("/runs/{run_id}/report")
def report(run_id: UUID, request: Request, response: Response):
    return _call(ai_store.get_report, str(run_id), _user(request, response), ai_assistant.report_markdown)
