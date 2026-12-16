"""Case API contract, auth and error tests. No database: the live app runs on a fake."""

import uuid
from collections.abc import Iterator

import pytest
from fastapi.testclient import TestClient

from phishdesk.api.app import app as mock_app
from phishdesk.api.app import create_app
from phishdesk.api.backend import (
    FIXTURE_FAILED,
    FIXTURE_QUEUED,
    FIXTURE_SUCCEEDED,
    CaseSnapshot,
    IdempotencyConflict,
    MockBackend,
    QueueUnavailable,
    Submitted,
)
from phishdesk.api.schemas import CaseCreated, CaseStatus, CaseView, Problem, ReporterReply
from phishdesk.contracts import validate_exchange
from phishdesk.worker.store import MAX_RAW_BYTES

TOKEN = "t" * 40
AUTH = {"Authorization": f"Bearer {TOKEN}"}
EML = {"Content-Type": "message/rfc822"}
MESSAGE = b"From: a@sender.test\r\nTo: b@corp.test\r\nSubject: hi\r\n\r\nbody\r\n"


class FakeBackend(MockBackend):
    """Mock data plus switches for the failure paths only the live backend has."""

    def __init__(self) -> None:
        super().__init__()
        self.fail_with: Exception | None = None

    def submit(self, raw: bytes, idempotency_key: str | None) -> Submitted:
        if self.fail_with is not None:
            raise self.fail_with
        return super().submit(raw, idempotency_key)

    def get(self, case_id: uuid.UUID) -> CaseSnapshot | None:
        if self.fail_with is not None:
            raise self.fail_with
        return super().get(case_id)


@pytest.fixture
def backend() -> FakeBackend:
    return FakeBackend()


@pytest.fixture
def live(backend: FakeBackend) -> Iterator[TestClient]:
    app = create_app(backend, token=TOKEN, mode="live")
    with TestClient(app, raise_server_exceptions=False) as client:
        yield client


@pytest.fixture
def mock() -> Iterator[TestClient]:
    with TestClient(mock_app) as client:
        yield client


def problem(response, status: int, code: str) -> None:  # type: ignore[no-untyped-def]
    assert response.status_code == status, response.text
    assert response.headers["content-type"] == "application/problem+json"
    assert Problem.model_validate_json(response.text).code == code


# --- contract --------------------------------------------------------------


def test_mock_and_live_publish_the_same_openapi(backend: FakeBackend) -> None:
    live_app = create_app(backend, token=TOKEN, mode="live")
    assert live_app.openapi() == mock_app.openapi()


def test_openapi_documents_routes_auth_and_eml_body() -> None:
    spec = mock_app.openapi()
    assert {"/v1/cases", "/v1/cases/{case_id}", "/v1/cases/{case_id}/status"} <= set(spec["paths"])
    post = spec["paths"]["/v1/cases"]["post"]
    assert "message/rfc822" in post["requestBody"]["content"]
    assert {"200", "202", "401", "409", "413", "415", "422", "503"} <= set(post["responses"])
    assert post["security"] == [{"HTTPBearer": []}]


def test_mock_fixture_cases_cover_every_state(mock: TestClient) -> None:
    states = {}
    for case_id in (FIXTURE_SUCCEEDED, FIXTURE_QUEUED, FIXTURE_FAILED):
        view = CaseView.model_validate_json(mock.get(f"/v1/cases/{case_id}").text)
        states[view.status.state] = view
        assert CaseStatus.model_validate_json(mock.get(f"/v1/cases/{case_id}/status").text)
        assert ReporterReply.model_validate_json(mock.get(f"/v1/cases/{case_id}/reply").text)
    assert set(states) == {"succeeded", "queued", "failed"}
    done = states["succeeded"]
    assert done.evidence is not None and done.verdict is not None
    validate_exchange(done.evidence, done.verdict)
    assert states["queued"].evidence is None and states["failed"].status.error_code


def test_mock_needs_no_token_and_serves_no_actions(mock: TestClient) -> None:
    assert mock.get("/health").json() == {"status": "ok", "mode": "synthetic_mock"}
    assert mock.get(f"/v1/cases/{FIXTURE_QUEUED}").status_code == 200
    problem(mock.post("/v1/actions", json={"execute": True}), 404, "not_found")
    problem(mock.get("/v1/cases"), 405, "method.not_allowed")


# --- submission ------------------------------------------------------------


def test_submit_then_follow_links(live: TestClient) -> None:
    first = live.post("/v1/cases", content=MESSAGE, headers=AUTH | EML)
    assert first.status_code == 202
    created = CaseCreated.model_validate_json(first.text)
    assert created.state == "queued"
    status = CaseStatus.model_validate_json(live.get(created.status_url, headers=AUTH).text)
    assert status.job_id == created.job_id
    reply = ReporterReply.model_validate_json(live.get(created.reply_url, headers=AUTH).text)
    assert "waiting for analysis" in reply.text


def test_resubmission_is_idempotent(live: TestClient) -> None:
    first = live.post("/v1/cases", content=MESSAGE, headers=AUTH | EML).json()
    again = live.post("/v1/cases", content=MESSAGE, headers=AUTH | EML)
    assert again.status_code == 200 and again.json() == first
    keyed = AUTH | EML | {"Idempotency-Key": "report-123"}
    assert live.post("/v1/cases", content=MESSAGE, headers=keyed).status_code == 202
    assert live.post("/v1/cases", content=MESSAGE, headers=keyed).status_code == 200


@pytest.mark.parametrize(
    ("headers", "body", "status", "code"),
    [
        ({"Content-Type": "text/plain"}, MESSAGE, 415, "request.unsupported_media_type"),
        ({}, MESSAGE, 415, "request.unsupported_media_type"),
        (EML, b"", 422, "request.empty_body"),
        (EML, b"x" * (MAX_RAW_BYTES + 1), 413, "request.too_large"),
        (EML | {"Idempotency-Key": "has space"}, MESSAGE, 422, "request.invalid_idempotency_key"),
        (EML | {"Idempotency-Key": "k" * 191}, MESSAGE, 422, "request.invalid_idempotency_key"),
    ],
    ids=["text-plain", "no-type", "empty", "too-large", "key-space", "key-too-long"],
)
def test_submit_rejects_bad_requests(live: TestClient, headers, body, status, code) -> None:  # type: ignore[no-untyped-def]
    problem(live.post("/v1/cases", content=body, headers=AUTH | headers), status, code)


def test_oversized_declared_length_is_refused_before_reading(live: TestClient) -> None:
    headers = AUTH | EML | {"Content-Length": str(MAX_RAW_BYTES + 1)}
    problem(live.post("/v1/cases", content=b"x", headers=headers), 413, "request.too_large")


def test_submit_maps_backend_failures(live: TestClient, backend: FakeBackend) -> None:
    backend.fail_with = IdempotencyConflict()
    problem(
        live.post("/v1/cases", content=MESSAGE, headers=AUTH | EML),
        409,
        "case.idempotency_conflict",
    )
    backend.fail_with = QueueUnavailable()
    problem(live.post("/v1/cases", content=MESSAGE, headers=AUTH | EML), 503, "queue.unavailable")


# --- auth and lookup errors ------------------------------------------------


@pytest.mark.parametrize("header", [None, "Bearer wrong", f"Basic {TOKEN}", f"Bearer {TOKEN}x"])
@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("post", "/v1/cases"),
        ("get", f"/v1/cases/{FIXTURE_SUCCEEDED}"),
        ("get", f"/v1/cases/{FIXTURE_SUCCEEDED}/status"),
        ("get", f"/v1/cases/{FIXTURE_SUCCEEDED}/reply"),
    ],
)
def test_live_case_routes_require_the_token(live: TestClient, header, method, path) -> None:  # type: ignore[no-untyped-def]
    headers = EML | ({"Authorization": header} if header else {})
    response = live.request(method, path, content=MESSAGE, headers=headers)
    problem(response, 401, "auth.required")
    assert response.headers["www-authenticate"] == "Bearer"


def test_health_is_open_and_reveals_no_data(live: TestClient) -> None:
    assert live.get("/health").json() == {"status": "ok", "mode": "live"}


@pytest.mark.parametrize(
    "case_id", [str(uuid.uuid4()), "not-a-uuid", "1' OR '1'='1", "../../etc/passwd"]
)
def test_unknown_and_malformed_ids_get_the_same_404(live: TestClient, case_id: str) -> None:
    for suffix in ("", "/status", "/reply"):
        response = live.get(f"/v1/cases/{case_id}{suffix}", headers=AUTH)
        if response.status_code == 404 and response.json().get("code") == "not_found":
            continue  # A path the router never matches; still a 404 problem.
        problem(response, 404, "case.not_found")


def test_server_errors_leak_nothing(live: TestClient, backend: FakeBackend) -> None:
    backend.fail_with = RuntimeError("secret subject: Payroll for ceo@corp.test")
    response = live.get(f"/v1/cases/{FIXTURE_SUCCEEDED}", headers=AUTH)
    problem(response, 500, "server.error")
    assert "secret" not in response.text and "corp" not in response.text


def test_live_mode_refuses_missing_or_weak_tokens(backend: FakeBackend) -> None:
    with pytest.raises(ValueError):
        create_app(backend, token=None, mode="live")
    with pytest.raises(ValueError):
        create_app(backend, token="short", mode="live")
