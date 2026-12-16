"""Case, status and reporter-reply routes, shared by the live API and the mock."""

import re
import uuid
from collections.abc import Callable
from typing import Annotated

from fastapi import APIRouter, Depends, Header, Request, Response
from fastapi.concurrency import run_in_threadpool

from phishdesk.api.backend import (
    CaseBackend,
    CaseSnapshot,
    IdempotencyConflict,
    QueueUnavailable,
)
from phishdesk.api.errors import ApiError, problem_responses
from phishdesk.api.reply import build_reply
from phishdesk.api.schemas import CaseCreated, CaseStatus, CaseView, ReporterReply
from phishdesk.worker.store import MAX_RAW_BYTES

# "client:" + key must fit the 200-character submission_key column.
_IDEMPOTENCY_KEY = re.compile(r"^[A-Za-z0-9_.:-]{1,190}$")
_EML_BODY = {
    "required": True,
    "content": {"message/rfc822": {"schema": {"type": "string", "format": "binary"}}},
}


async def _read_capped(request: Request, limit: int) -> bytes:
    declared = request.headers.get("content-length")
    if declared is not None and (not declared.isdigit() or int(declared) > limit):
        raise ApiError(413, "request.too_large", "Request body too large")
    body = bytearray()
    async for chunk in request.stream():
        body += chunk
        if len(body) > limit:
            raise ApiError(413, "request.too_large", "Request body too large")
    return bytes(body)


def _case_id(value: str) -> uuid.UUID:
    # Malformed and unknown IDs get the same 404, so IDs cannot be probed by shape.
    try:
        return uuid.UUID(value)
    except ValueError:
        raise ApiError(404, "case.not_found", "Case not found") from None


def build_router(backend: CaseBackend, auth: Callable[..., None]) -> APIRouter:
    router = APIRouter(prefix="/v1/cases", tags=["cases"], dependencies=[Depends(auth)])

    async def snapshot(case_id: str) -> CaseSnapshot:
        found = await run_in_threadpool(backend.get, _case_id(case_id))
        if found is None:
            raise ApiError(404, "case.not_found", "Case not found")
        return found

    @router.post(
        "",
        status_code=202,
        response_model=CaseCreated,
        openapi_extra={"requestBody": _EML_BODY},
        responses={
            200: {"model": CaseCreated, "description": "Already submitted"},
            **problem_responses(409, 413, 415, 503),
        },
        summary="Submit a reported message (.eml) for analysis",
    )
    async def submit(
        request: Request,
        response: Response,
        idempotency_key: Annotated[str | None, Header(alias="Idempotency-Key")] = None,
    ) -> CaseCreated:
        media = request.headers.get("content-type", "").split(";")[0].strip().lower()
        if media != "message/rfc822":
            raise ApiError(415, "request.unsupported_media_type", "Send message/rfc822")
        if idempotency_key is not None and not _IDEMPOTENCY_KEY.fullmatch(idempotency_key):
            raise ApiError(422, "request.invalid_idempotency_key", "Invalid Idempotency-Key")
        raw = await _read_capped(request, MAX_RAW_BYTES)
        if not raw:
            raise ApiError(422, "request.empty_body", "Empty message")
        try:
            sub = await run_in_threadpool(backend.submit, raw, idempotency_key)
        except IdempotencyConflict:
            raise ApiError(409, "case.idempotency_conflict", "Idempotency key reused") from None
        except QueueUnavailable:
            raise ApiError(503, "queue.unavailable", "Queue unavailable; retry") from None
        if not sub.created:
            response.status_code = 200
        base = f"/v1/cases/{sub.case_id}"
        return CaseCreated(
            case_id=sub.case_id,
            job_id=sub.job_id,
            state=sub.state,
            case_url=base,
            status_url=f"{base}/status",
            reply_url=f"{base}/reply",
        )

    @router.get("/{case_id}", response_model=CaseView, responses=problem_responses())
    async def get_case(case_id: str) -> CaseView:
        found = await snapshot(case_id)
        return CaseView(
            case_id=found.case_id,
            source=found.source,
            created_at=found.created_at,
            status=found.status,
            evidence=found.evidence,
            verdict=found.verdict,
        )

    @router.get("/{case_id}/status", response_model=CaseStatus, responses=problem_responses())
    async def get_status(case_id: str) -> CaseStatus:
        return (await snapshot(case_id)).status

    @router.get("/{case_id}/reply", response_model=ReporterReply, responses=problem_responses())
    async def get_reply(case_id: str) -> ReporterReply:
        found = await snapshot(case_id)
        text = build_reply(found.status.state, found.evidence, found.verdict)
        return ReporterReply(case_id=found.case_id, text=text)

    return router
