"""API app factory. `app` here is the loopback-only synthetic mock.

The mock serves fixtures through the same routes and response shapes as the live
API, so the dashboard can be built without PostgreSQL or Redis. It never serves real
case data. The live API is `phishdesk.api.live:app` and requires a token.
"""

from collections.abc import Callable
from typing import Literal

from fastapi import FastAPI

from phishdesk.api import errors
from phishdesk.api.auth import require_token
from phishdesk.api.backend import CaseBackend, MockBackend
from phishdesk.api.cases import build_router
from phishdesk.contracts import EvidenceV1, VerdictV1
from phishdesk.demo import fixture_exchange

Mode = Literal["synthetic_mock", "live"]


def create_app(backend: CaseBackend, *, token: str | None, mode: Mode) -> FastAPI:
    """Both modes publish the same OpenAPI document; only data and token checks differ."""
    if mode == "live" and token is None:
        raise ValueError("The live API requires a token")
    app = FastAPI(
        title="PhishDesk API",
        version="0.1.0",
        description="Case submission, status and reporter reply. The synthetic mock "
        "serves fixtures and ignores the token; the live API requires it. No mailbox "
        "actions, model calls or sandbox navigation. Bind to loopback only.",
    )
    errors.install(app)
    auth: Callable[..., None] = require_token(token if mode == "live" else None)

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "mode": mode}

    @app.get("/v1/demo/evidence", response_model=EvidenceV1)
    def demo_evidence() -> EvidenceV1:
        return fixture_exchange()[0]

    @app.get("/v1/demo/verdict", response_model=VerdictV1)
    def demo_verdict() -> VerdictV1:
        return fixture_exchange()[1]

    app.include_router(build_router(backend, auth))
    return app


app = create_app(MockBackend(), token=None, mode="synthetic_mock")
