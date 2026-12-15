"""C07 against real PostgreSQL: the live case API over the C06 store and parse job."""

import uuid
from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session, sessionmaker

from phishdesk.api.app import create_app
from phishdesk.api.backend import LiveBackend
from phishdesk.api.schemas import CaseCreated, CaseStatus, CaseView, ReporterReply
from phishdesk.worker import store
from phishdesk.worker.pipeline import RunOutcome, run_parse_job

MIME = Path(__file__).resolve().parents[1] / "fixtures" / "mime"
RAW = (MIME / "01-plain.eml").read_bytes()
OTHER = (MIME / "02-utf8.eml").read_bytes()
TOKEN = "live-test-token-" + "x" * 32
HEADERS = {"Authorization": f"Bearer {TOKEN}", "Content-Type": "message/rfc822"}


class Queue:
    """Records enqueued job IDs; can be told to fail like a broker outage."""

    def __init__(self) -> None:
        self.sent: list[uuid.UUID] = []
        self.down = False

    def __call__(self, job_id: uuid.UUID) -> None:
        if self.down:
            raise ConnectionError("broker unavailable")
        self.sent.append(job_id)


@pytest.fixture
def queue() -> Queue:
    return Queue()


@pytest.fixture
def client(sessions: sessionmaker[Session], queue: Queue) -> Iterator[TestClient]:
    app = create_app(LiveBackend(sessions, queue), token=TOKEN, mode="live")
    with TestClient(app) as test_client:
        yield test_client


def post(client: TestClient, raw: bytes = RAW, **headers: str) -> CaseCreated:
    response = client.post("/v1/cases", content=raw, headers=HEADERS | headers)
    assert response.status_code in (200, 202), response.text
    return CaseCreated.model_validate_json(response.text)


def test_submit_persists_queues_and_reports_status(
    client: TestClient, sessions: sessionmaker[Session], queue: Queue
) -> None:
    created = post(client)
    assert queue.sent == [created.job_id]
    status = CaseStatus.model_validate_json(client.get(created.status_url, headers=HEADERS).text)
    assert (status.state, status.attempts) == ("queued", 0)
    view = CaseView.model_validate_json(client.get(created.case_url, headers=HEADERS).text)
    assert view.evidence is None and view.verdict is None and view.source == "synthetic"


def test_parsed_case_returns_evidence_and_reply(
    client: TestClient, sessions: sessionmaker[Session]
) -> None:
    created = post(client)
    assert run_parse_job(sessions, created.job_id) is RunOutcome.SUCCEEDED
    view = CaseView.model_validate_json(client.get(created.case_url, headers=HEADERS).text)
    assert view.status.state == "succeeded"
    assert view.evidence is not None and view.evidence.case_id == created.case_id
    reply = ReporterReply.model_validate_json(client.get(created.reply_url, headers=HEADERS).text)
    assert "verdict is not available" in reply.text


def test_resubmission_returns_the_same_case_without_a_new_job(
    client: TestClient, sessions: sessionmaker[Session], queue: Queue
) -> None:
    first = post(client)
    response = client.post("/v1/cases", content=RAW, headers=HEADERS)
    assert response.status_code == 200
    assert CaseCreated.model_validate_json(response.text) == first
    # Still queued, so it is sent again; claim() makes the duplicate a no-op.
    assert queue.sent == [first.job_id, first.job_id]
    with sessions() as s:
        assert s.query(store.CaseRow).count() == 1 and s.query(store.JobRow).count() == 1


def test_finished_job_is_not_requeued(
    client: TestClient, sessions: sessionmaker[Session], queue: Queue
) -> None:
    first = post(client)
    run_parse_job(sessions, first.job_id)
    post(client)
    assert queue.sent == [first.job_id]


def test_idempotency_key_reused_for_another_message_is_a_conflict(client: TestClient) -> None:
    post(client, RAW, **{"Idempotency-Key": "report-1"})
    response = client.post(
        "/v1/cases", content=OTHER, headers=HEADERS | {"Idempotency-Key": "report-1"}
    )
    assert response.status_code == 409
    assert response.json()["code"] == "case.idempotency_conflict"


def test_broker_outage_returns_503_and_a_retry_repairs_it(
    client: TestClient, sessions: sessionmaker[Session], queue: Queue
) -> None:
    queue.down = True
    response = client.post("/v1/cases", content=RAW, headers=HEADERS)
    assert response.status_code == 503 and response.json()["code"] == "queue.unavailable"
    with sessions() as s:  # The case is saved and queued despite the outage.
        assert s.query(store.JobRow).one().state is store.JobState.QUEUED
    queue.down = False
    retried = post(client)
    assert queue.sent == [retried.job_id]


def test_failed_job_shows_a_static_code_only(
    client: TestClient, sessions: sessionmaker[Session]
) -> None:
    created = post(client)

    def broken(raw: bytes, *, case_id: uuid.UUID) -> None:
        raise RuntimeError("Subject: Payroll for ceo@corp.test")

    for _ in range(3):
        run_parse_job(sessions, created.job_id, parser=broken)  # type: ignore[arg-type]
    response = client.get(created.case_url, headers=HEADERS)
    view = CaseView.model_validate_json(response.text)
    assert view.status.state == "failed" and view.status.error_code == "job.exception"
    assert "Payroll" not in response.text and "corp" not in response.text
    reply = client.get(created.reply_url, headers=HEADERS).json()["text"]
    assert "security analyst" in reply


def test_case_record_never_reads_raw_bytes(sessions: sessionmaker[Session]) -> None:
    with sessions.begin() as s:
        sub = store.submit_case(s, RAW)
    with sessions() as s:
        record = store.case_record(s, sub.case_id)
        assert record is not None and record.result is None
        assert not any(isinstance(v, bytes) for v in vars(record).values())
        assert store.case_record(s, uuid.uuid4()) is None
