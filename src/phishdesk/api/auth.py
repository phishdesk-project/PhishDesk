"""Interim shared-token authentication until SEC01 adds users, roles and sessions.

The live API requires `Authorization: Bearer <token>` on every case route. The mock
declares the same scheme, so both publish one OpenAPI document, but ignores it.
"""

import hmac
from collections.abc import Callable
from typing import Annotated

from fastapi import Depends
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from phishdesk.api.errors import ApiError

MIN_TOKEN_CHARS = 32
bearer = HTTPBearer(auto_error=False, description="Shared API token (interim, until SEC01)")


def validate_token(token: str) -> str:
    if len(token) < MIN_TOKEN_CHARS or token != token.strip():
        raise ValueError(f"API token must be at least {MIN_TOKEN_CHARS} characters, no spaces")
    return token


def require_token(token: str | None) -> Callable[..., None]:
    """A dependency that checks the bearer token, or accepts anything when None."""
    expected = validate_token(token).encode() if token is not None else None

    def check(
        credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
    ) -> None:
        if expected is None:
            return
        given = credentials.credentials.encode() if credentials else b""
        if not hmac.compare_digest(given, expected):
            raise ApiError(401, "auth.required", "Authentication required")

    return check
