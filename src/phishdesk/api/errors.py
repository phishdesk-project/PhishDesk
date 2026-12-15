"""Problem-details errors with static codes. Request and message content never appear."""

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from phishdesk.api.schemas import Problem

PROBLEM_JSON = "application/problem+json"
_GENERIC = {
    400: ("request.invalid", "Bad request"),
    401: ("auth.required", "Authentication required"),
    404: ("not_found", "Not found"),
    405: ("method.not_allowed", "Method not allowed"),
    413: ("request.too_large", "Request body too large"),
    415: ("request.unsupported_media_type", "Unsupported media type"),
    422: ("request.invalid", "Invalid request"),
}


class ApiError(Exception):
    def __init__(self, status: int, code: str, title: str) -> None:
        super().__init__(code)
        self.status, self.code, self.title = status, code, title


def problem(status: int, code: str, title: str) -> JSONResponse:
    body = Problem(title=title, status=status, code=code).model_dump()
    headers = {"WWW-Authenticate": "Bearer"} if status == 401 else None
    return JSONResponse(body, status_code=status, media_type=PROBLEM_JSON, headers=headers)


def install(app: FastAPI) -> None:
    @app.exception_handler(ApiError)
    async def api_error(_: Request, exc: ApiError) -> JSONResponse:
        return problem(exc.status, exc.code, exc.title)

    @app.exception_handler(StarletteHTTPException)
    async def http_error(_: Request, exc: StarletteHTTPException) -> JSONResponse:
        code, title = _GENERIC.get(exc.status_code, ("request.error", "Request failed"))
        return problem(exc.status_code, code, title)

    # FastAPI's default 422 body echoes the submitted input; this one never does.
    @app.exception_handler(RequestValidationError)
    async def validation_error(_: Request, __: RequestValidationError) -> JSONResponse:
        return problem(422, "request.invalid", "Invalid request")

    @app.exception_handler(Exception)
    async def server_error(_: Request, __: Exception) -> JSONResponse:
        return problem(500, "server.error", "Internal server error")


_TITLES = {s: title for s, (_, title) in _GENERIC.items()} | {
    409: "Idempotency key reused for a different message",
    503: "Queue unavailable; the case is saved, retry the request",
}


def problem_responses(*statuses: int) -> dict[int | str, dict[str, object]]:
    """OpenAPI entries for 401/404/422 plus any extra statuses a route can return."""
    return {
        s: {"model": Problem, "content": {PROBLEM_JSON: {}}, "description": _TITLES[s]}
        for s in (401, 404, 422, *statuses)
    }
