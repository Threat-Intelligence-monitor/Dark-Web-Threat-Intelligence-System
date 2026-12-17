"""Durable, account-scoped AI conversations on the active collector database."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import re
from uuid import NAMESPACE_URL, uuid4, uuid5

from darkweb_collector import ai_continuation
from darkweb_collector.ai_evidence import interrupted_search, mark_web_review, report_text
from darkweb_collector.ai_provider_settings import RESEARCH_LIMITS
from darkweb_collector.db import get_db_connection


class AssistantError(ValueError):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


def ensure_ai_schema(connection):
    connection.execute("""CREATE TABLE IF NOT EXISTS ai_assistant_chats (
        id TEXT PRIMARY KEY, owner TEXT NOT NULL, username TEXT NOT NULL, title TEXT NOT NULL,
        scopes_json TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL)""")
    connection.execute("""CREATE TABLE IF NOT EXISTS ai_assistant_runs (
        id TEXT PRIMARY KEY, conversation_id TEXT NOT NULL REFERENCES ai_assistant_chats(id),
        question TEXT NOT NULL, status TEXT NOT NULL, stage TEXT NOT NULL,
        lease_token TEXT NOT NULL DEFAULT '', lease_until TEXT NOT NULL DEFAULT '',
        plan_json TEXT NOT NULL DEFAULT '{}', evidence_json TEXT NOT NULL DEFAULT '[]',
        coverage_json TEXT NOT NULL DEFAULT '[]', answer TEXT NOT NULL DEFAULT '',
        error TEXT NOT NULL DEFAULT '', report TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL, completed_at TEXT NOT NULL DEFAULT '')""")
    connection.execute("CREATE INDEX IF NOT EXISTS idx_ai_chats_owner ON ai_assistant_chats(owner, updated_at)")
    connection.execute("CREATE INDEX IF NOT EXISTS idx_ai_runs_chat ON ai_assistant_runs(conversation_id, created_at)")
    connection.execute("CREATE INDEX IF NOT EXISTS idx_ai_runs_queue ON ai_assistant_runs(status, created_at)")


EVENT_MODULES = {"data_leak": "data_leak", "ransomware": "ransomware", "vulnerability": "vulnerability_alerts"}


def scopes(user) -> set[str]:
    admin = user.get("role") == "admin"
    modules = set(user.get("modules") or [])
    allowed = {"web"}
    if admin or "intelligence_search" in modules:
        allowed.add("intelligence_search")
    for kind, module in EVENT_MODULES.items():
        if admin or module in modules or "intelligence_search" in modules:
            allowed.add(kind)
        if admin or module in modules:
            allowed.add("detail:" + kind)
    if admin or "file_monitoring" in modules:
        allowed.update(("code", "documents"))
    if admin or "social_monitoring" in modules:
        allowed.add("telegram")
    return allowed


def saved_scopes(row) -> set[str]:
    # Earlier chats stored both names for the same social_monitoring permission.
    return {"telegram" if key == "social" else key for key in json.loads(row["scopes_json"])}


def owner_key(user) -> str:
    # Deleting and recreating a username must not transfer its saved answers.
    return dumps([str(user["username"]).casefold(), user.get("created_at"), user.get("role")])


def dumps(value) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def _serialize_writers(connection):
    if getattr(connection, "backend_name", "") == "postgresql":
        connection.execute("SELECT pg_advisory_xact_lock(hashtext(current_schema()), hashtext('ai-assistant-queue'))")
    else:
        connection.execute("BEGIN IMMEDIATE")


def _check_chat(row, user):
    if row is None or row["owner"] != owner_key(user):
        raise AssistantError(404, "会话不存在")
    if not saved_scopes(row).issubset(scopes(user)):
        raise AssistantError(403, "当前账号的数据源权限已变更，请新建会话")
    return dict(row)


def _read_chat(connection, chat_id, user):
    row = connection.execute("SELECT * FROM ai_assistant_chats WHERE id=?", (chat_id,)).fetchone()
    return _check_chat(row, user)


def resolve_origin_links(selected, candidates):
    sources = {item["id"]: item for item in candidates}
    visible = {item["id"] for item in selected}
    for item in selected:
        origin = item.get("same_origin_as")
        if origin and origin not in visible:
            item.pop("same_origin_as")
            source = sources.get(origin, {})
            item["origin_url"] = source.get("url") or source.get("detail_url") or ""
            item["origin_note"] = "与已检索的原始材料同源"
    return selected


def public_run(row, *, include_candidates=False):
    result = {key: row[key] for key in ("id", "conversation_id", "question", "status", "stage", "answer",
                                          "error", "created_at", "completed_at")}
    for key in ("evidence", "coverage", "plan"):
        result[key] = json.loads(row[key + "_json"])
    for source in result["coverage"]:
        mark_web_review(source)
    if result["status"] in {"failed", "succeeded"}:
        message = interrupted_search(result["plan"], result["evidence"], result["coverage"])
        # Older workers closed an interrupted search as a successful empty answer. Project
        # that outcome on read so history and cached reports cannot imply a completed search.
        if message and (result["status"] == "succeeded" or result["error"] in (
                message, "", "本次没有可用的数据源，请检查账号权限和来源连接")):
            result.update(status="failed", stage="failed", outcome="research_interrupted", error=message, answer="")
    continuation = result["plan"].get("continuation")
    cited = ai_continuation.cited_ids(result["answer"]) if not include_candidates else set()
    if not include_candidates and (result["status"] == "succeeded" or continuation):
        candidates = result["evidence"]
        visible = [item for item in candidates if item["id"] in cited or (continuation and ai_continuation.inherited(item))]
        result["evidence"] = resolve_origin_links(visible, candidates)
        if continuation:
            for item in visible:
                item["cited_this_run"] = item["id"] in cited
            continuation.update({state: sum(item.get("continuation_state") == state for item in visible)
                                 for state in ("retained", "added", "updated")})
    elif result["status"] == "cancelled" and not include_candidates:
        result["evidence"] = []
    if not include_candidates:
        for item in result["evidence"]:
            item.pop("_passage_hashes", None)
            if not continuation and result["plan"].get("mode") == "refine" and item.get("continuation_state"):
                item["continuation_state"] = "retained"
                item["cited_this_run"] = item.get("id") in cited
        if result["plan"].get("search_objectives"):
            from darkweb_collector import ai_investigation
            result["investigation"] = ai_investigation.evidence_map(result["plan"], result["evidence"])
    return result


def _policy_stop(run):
    return any(step.get(field) in {"content_filter", "refused"} for entry in run["coverage"]
               for step in entry.get("research_steps", ()) for field in ("termination_reason", "stop_reason"))


def _offer_prior_report(run, earlier, allowed):
    """Point to a separate, previously cited report inside this already-authorized chat."""
    if run.get("outcome") != "research_interrupted":
        return
    if _policy_stop(run):
        return
    plan = run["plan"]
    subject = (plan.get("subject") or "").strip().casefold()
    sources = set(plan.get("sources") or ())
    if not subject or not sources or re.search(r"(?<![a-z0-9])E[1-9]\d*(?!\d)", run["question"], re.I):
        return
    kinds = set(plan.get("event_types") or EVENT_MODULES)
    allowed_sources = sources & allowed
    allowed_kinds = kinds & allowed if "events" in sources else set()
    for prior in earlier:
        evidence, previous = prior["evidence"], prior["plan"]
        if (prior["status"] != "succeeded" or not evidence or not prior["completed_at"]
                or prior["completed_at"] > run["created_at"] or prior["question"] != run["question"]
                or (previous.get("subject") or "").strip().casefold() != subject
                or any((previous.get(k) or "") != (plan.get(k) or "") for k in ("start_date", "end_date", "time_basis"))
                or set(previous.get("event_types") or EVENT_MODULES) != kinds):
            continue
        cited = ai_continuation.cited_ids(prior["answer"])
        if (not cited or not cited.issubset(item["id"] for item in evidence)
                or any(item["id"] not in cited and not (previous.get("continuation") and ai_continuation.inherited(item))
                       for item in evidence)):
            continue
        if any((item.get("event_type") not in allowed_kinds if item.get("source") == "events"
                else item.get("source") not in allowed_sources) for item in evidence):
            continue
        run["prior_report"] = {"run_id": prior["id"], "completed_at": prior["completed_at"], "evidence_count": len(cited)}
        return


def list_chats(user, limit: int, offset: int):
    with get_db_connection() as db:
        rows = db.execute("SELECT id,title,scopes_json,created_at,updated_at FROM ai_assistant_chats "
                          "WHERE owner=? ORDER BY updated_at DESC,id DESC", (owner_key(user),))
        allowed = scopes(user)
        selected = []
        for row in iter(rows.fetchone, None):
            if not saved_scopes(row).issubset(allowed):
                continue
            if offset:
                offset -= 1
                continue
            selected.append({k: row[k] for k in ("id", "title", "created_at", "updated_at")})
            if len(selected) >= limit:
                break
        rows.close()
    return selected


def read_chat(chat_id, user):
    with get_db_connection() as db:
        chat = _read_chat(db, chat_id, user)
        rows = db.execute("SELECT * FROM ai_assistant_runs WHERE conversation_id=? ORDER BY created_at,id",
                          (chat_id,)).fetchall()
        runs = [public_run(row) for row in rows]
        history = {}
        allowed = saved_scopes(chat)
        for run in runs:
            if run.get("outcome") == "research_interrupted":
                _offer_prior_report(run, reversed(history.get(run["question"], ())), allowed)
            elif run["status"] == "succeeded" and run["evidence"]:
                history.setdefault(run["question"], []).append(run)
        return {**{k: chat[k] for k in ("id", "title", "created_at", "updated_at")}, "runs": runs}


def read_run(run_id, user):
    with get_db_connection() as db:
        row = db.execute("SELECT * FROM ai_assistant_runs WHERE id=?", (run_id,)).fetchone()
        if row is None:
            raise AssistantError(404, "提问记录不存在")
        chat = _read_chat(db, row["conversation_id"], user)
        run = public_run(row)
        if run.get("outcome") == "research_interrupted":
            older = db.execute("SELECT * FROM ai_assistant_runs WHERE conversation_id=? AND question=? AND status='succeeded' "
                               "AND (created_at<? OR (created_at=? AND id<?)) ORDER BY created_at DESC,id DESC",
                               (run["conversation_id"], run["question"], run["created_at"], run["created_at"], run_id))
            try:
                _offer_prior_report(run, (public_run(r) for r in iter(older.fetchone, None)), saved_scopes(chat))
            finally:
                older.close()
        return run


def enqueue(user, question: str, chat_id: str | None, request_id: str, *, configured: bool,
            web_depth: str = "standard", native_provider: str | None = None, expected_provider: str | None = None,
            research_limits=None):
    owner = owner_key(user)
    run_id = str(uuid5(NAMESPACE_URL, dumps([owner, request_id])))
    with get_db_connection() as db:
        _serialize_writers(db)
        existing = db.execute("SELECT conversation_id,question,plan_json FROM ai_assistant_runs WHERE id=?", (run_id,)).fetchone()
        if existing:
            _read_chat(db, existing["conversation_id"], user)
            saved_plan = json.loads(existing["plan_json"])
            if (existing["question"] != question or saved_plan.get("web_depth", "standard") != web_depth
                    or (expected_provider and web_depth == "deep" and expected_provider != saved_plan.get("web_provider", "openai"))
                    or (chat_id and chat_id != existing["conversation_id"])):
                raise AssistantError(409, "请求编号已用于另一条提问")
            return {"run_id": run_id, "conversation_id": existing["conversation_id"]}
        if not configured:
            raise AssistantError(503, "请先由管理员配置模型 API")
        plan = {"web_depth": web_depth}
        if web_depth == "deep":
            if not native_provider:
                raise AssistantError(422, "深度检索需要已配置的公网检索服务")
            if expected_provider and expected_provider != native_provider:
                raise AssistantError(409, "联网服务已切换，请确认后重新提问")
            plan["web_provider"] = native_provider
            if research_limits is not None:
                if (not isinstance(research_limits, dict) or set(research_limits) != set(RESEARCH_LIMITS)
                        or any(type(research_limits[k]) is not int or not low <= research_limits[k] <= high
                               for k, (low, high, _) in RESEARCH_LIMITS.items())):
                    raise AssistantError(422, "深度检索的查询次数或原文篇数上限无效")
                plan["research_limits"] = dict(research_limits)
        stamp = now()
        if chat_id:
            _read_chat(db, chat_id, user)
            if db.execute("SELECT 1 FROM ai_assistant_runs WHERE conversation_id=? "
                          "AND status IN ('queued','running') LIMIT 1", (chat_id,)).fetchone():
                raise AssistantError(409, "当前会话的上一条提问仍在处理")
        if db.execute("SELECT COUNT(*) FROM ai_assistant_runs WHERE status IN ('queued','running')").fetchone()[0] >= 32:
            raise AssistantError(429, "问答队列已满，请稍后重试")
        if chat_id is None:
            chat_id = str(uuid4())
            db.execute("INSERT INTO ai_assistant_chats(id,owner,username,title,scopes_json,created_at,updated_at) "
                       "VALUES (?,?,?,?,?,?,?)", (chat_id, owner, user["username"], " ".join(question.split())[:80],
                                                  dumps(sorted(scopes(user))), stamp, stamp))
        db.execute("INSERT INTO ai_assistant_runs(id,conversation_id,question,status,stage,created_at,plan_json) "
                   "VALUES (?,?,?,'queued','queued',?,?)", (run_id, chat_id, question, stamp, dumps(plan)))
        db.execute("UPDATE ai_assistant_chats SET updated_at=? WHERE id=?", (stamp, chat_id))
    return {"run_id": run_id, "conversation_id": chat_id}


def lease_expiry() -> str:
    return (datetime.now(timezone.utc) + timedelta(minutes=15)).isoformat(timespec="microseconds")


def claim_next():
    with get_db_connection() as db:
        if not db.execute("SELECT 1 FROM ai_assistant_runs WHERE status='queued' OR "
                          "(status='running' AND lease_until<=?) LIMIT 1", (now(),)).fetchone():
            return None
        _serialize_writers(db)
        stamp = now()
        db.execute("UPDATE ai_assistant_runs SET status='failed',stage='failed',completed_at=?,lease_token='',"
                   "error='上次执行中断，请重新提问' WHERE status='running' AND lease_until<=?", (stamp, stamp))
        row = db.execute("SELECT r.id,r.question,r.plan_json,r.conversation_id,r.created_at,c.username,c.owner,c.scopes_json "
                         "FROM ai_assistant_runs r JOIN ai_assistant_chats c ON c.id=r.conversation_id "
                         "WHERE r.status='queued' ORDER BY r.created_at,r.id LIMIT 1").fetchone()
        if row is None:
            return None
        token = str(uuid4())
        db.execute("UPDATE ai_assistant_runs SET status='running',stage='planning',lease_token=?,lease_until=? "
                   "WHERE id=?", (token, lease_expiry(), row["id"]))
        return {**dict(row), "token": token}


def previous_run(job):
    expanding = ai_continuation.is_request(job.get("question"))
    states = "('succeeded','failed','cancelled')" if expanding else "('succeeded')"
    where = ["r.conversation_id=?", f"r.status IN {states}"]
    params = [job["conversation_id"]]
    if job.get("owner"):
        where.append("c.owner=?")
        params.append(job["owner"])
    if job.get("created_at"):
        where.append("(r.created_at<? OR (r.created_at=? AND r.id<?))")
        params.extend((job["created_at"], job["created_at"], job["id"]))
    with get_db_connection() as db:
        cursor = db.execute("SELECT r.* FROM ai_assistant_runs r JOIN ai_assistant_chats c ON c.id=r.conversation_id WHERE "
                            + " AND ".join(where) + " ORDER BY r.created_at DESC,r.id DESC", tuple(params))
        try:
            for row in iter(cursor.fetchone, None):
                previous = public_run(row, include_candidates=True)
                if previous["status"] == "succeeded":
                    if expanding or previous["plan"].get("continuation"):
                        previous["evidence"] = ai_continuation.baseline_rows(previous)
                    return previous
                if expanding:
                    return {**previous, "evidence": [], "answer": ""}
        finally:
            cursor.close()
        return None


def _continuation_context(job, question, plan, allowed, previous):
    if not ai_continuation.is_request(question) or not all(job.get(k) for k in ("id", "conversation_id", "owner")):
        return None
    adjacent = ai_continuation.implicit(question)
    chat_id = job["conversation_id"]
    with get_db_connection() as db:
        current = db.execute("SELECT r.created_at,c.scopes_json FROM ai_assistant_runs r JOIN ai_assistant_chats c "
                             "ON c.id=r.conversation_id WHERE r.id=? AND c.id=? AND c.owner=?",
                             (job["id"], chat_id, job["owner"])).fetchone()
        if current is None or not saved_scopes(current).issubset(allowed):
            return None
        anchor, before_id = current["created_at"], job["id"]
        before, named, selected = anchor, "", None
        batch = 1 if adjacent else 24
        while True:
            # Read bounded pages of metadata. Only fetch evidence for a named subject, or the adjacent
            # turn of a subjectless follow-up. A second distinct named subject makes the reference ambiguous.
            page = db.execute("SELECT id,created_at,plan_json FROM ai_assistant_runs WHERE conversation_id=? AND "
                              "status IN ('succeeded','failed','cancelled') AND (created_at<? OR (created_at=? AND id<?)) "
                              "ORDER BY created_at DESC,id DESC LIMIT ?", (chat_id, before, before, before_id, batch)).fetchall()
            for meta in page:
                try:
                    saved = json.loads(meta["plan_json"] or "{}")
                except (TypeError, ValueError):
                    continue
                if not isinstance(saved, dict):
                    continue
                subject = ai_continuation.subject_key(saved.get("subject"))
                if not subject or subject.startswith("未具名") or saved.get("subject_status") == "unidentified":
                    continue
                if not adjacent:
                    match = ai_continuation.mention(question, subject)
                    if not match:
                        continue
                    if (named and named != subject) or ai_continuation.multiple_targets(match):
                        return None
                    named = subject
                if selected or (plan is not None and subject != ai_continuation.subject_key(plan.get("subject"))):
                    continue
                if previous and (previous.get("id"), previous.get("conversation_id")) == (meta["id"], chat_id):
                    candidate = previous
                else:
                    record = db.execute("SELECT * FROM ai_assistant_runs WHERE conversation_id=? AND id=?",
                                        (chat_id, meta["id"])).fetchone()
                    if record is None:
                        continue
                    candidate = public_run(record, include_candidates=True)
                if _policy_stop(candidate):
                    return None
                if not candidate["completed_at"] or candidate["completed_at"] > anchor:
                    continue
                evidence = ai_continuation.baseline_rows(candidate)
                if evidence:
                    if not ai_continuation.compatible(candidate, saved if plan is None else plan, allowed):
                        continue
                elif not (adjacent and plan is None):
                    continue
                sources = [s for s in saved.get("sources", ()) if s in allowed or
                           (s == "events" and set(saved.get("event_types") or EVENT_MODULES).intersection(allowed))]
                selected = {**candidate, "plan": {**saved, "sources": sources}, "evidence": evidence,
                            "answer": candidate["answer"] if evidence else ""}
            if adjacent or len(page) < batch:
                return selected
            before, before_id = page[-1]["created_at"], page[-1]["id"]


def planning_context(job, question, allowed, previous):
    if ai_continuation.starts_new(question):
        return None
    if not ai_continuation.is_request(question):
        return previous
    return _continuation_context(job, question, None, allowed, previous)


def continuation_run(job, question, plan, allowed, previous):
    return _continuation_context(job, question, plan, allowed, previous)


def active(job):
    if not job.get("token") or not job.get("id"):
        return False
    with get_db_connection() as db:
        return bool(db.execute("SELECT 1 FROM ai_assistant_runs WHERE id=? AND status='running' AND lease_token=?",
                               (job["id"], job["token"])).fetchone())


def cancel(run_id, user):
    with get_db_connection() as db:
        _serialize_writers(db)
        row = db.execute("SELECT conversation_id FROM ai_assistant_runs WHERE id=?", (run_id,)).fetchone()
        if row is None:
            raise AssistantError(404, "提问记录不存在")
        _read_chat(db, row["conversation_id"], user)
        db.execute("UPDATE ai_assistant_runs SET status='cancelled',stage='cancelled',lease_token='',lease_until='',"
                   "completed_at=? WHERE id=? AND status IN ('queued','running')", (now(), run_id))
    return read_run(run_id, user)


def advance(job, stage, **values):
    # Only the lease holder may publish. The report and answer share the same immutable evidence.
    columns = {"plan": "plan_json", "evidence": "evidence_json", "coverage": "coverage_json",
               "answer": "answer", "error": "error"}
    changes = {"stage": stage, "lease_until": lease_expiry()}
    for key, value in values.items():
        column = columns[key]
        changes[column] = dumps(value) if column.endswith("_json") else value
    if stage in {"failed", "succeeded"}:
        changes.update(status=stage, completed_at=now(), lease_token="", lease_until="")
    with get_db_connection() as db:
        changed = db.execute("UPDATE ai_assistant_runs SET " + ",".join(k + "=?" for k in changes)
                             + " WHERE id=? AND status='running' AND lease_token=?",
                             (*changes.values(), job["id"], job["token"])).rowcount
        if changed != 1:
            raise AssistantError(409, "任务已结束")


def get_report(run_id, user, render):
    with get_db_connection() as db:
        row = db.execute("SELECT * FROM ai_assistant_runs WHERE id=?", (run_id,)).fetchone()
        if row is None:
            raise AssistantError(404, "提问记录不存在")
        chat = _read_chat(db, row["conversation_id"], user)
        run = public_run(row)
        if run.get("outcome") == "research_interrupted":
            raise AssistantError(409, "本轮检索未完成，没有可导出的新报告")
        if run["status"] != "succeeded":
            raise AssistantError(409, "回答完成后可生成报告")
        title = " ".join(run["question"].split())[:80] or chat["title"]
        if run["plan"].get("answer_kind") == "actor_profile" and run["plan"].get("subject"):
            title = run["plan"]["subject"] + " 威胁组织画像"
        markdown = row["report"] or render(title, run)
        if row["report"] and title != chat["title"]:
            header, newline, body = markdown.partition("\n")
            if header == "# " + report_text(chat["title"]):
                markdown = "# " + report_text(title) + newline + body
        if not row["report"]:
            db.execute("UPDATE ai_assistant_runs SET report=? WHERE id=? AND report=''", (markdown, run_id))
        return {"title": title, "run_id": run_id, "markdown": markdown}
