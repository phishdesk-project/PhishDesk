"""Where case routes get their data: PostgreSQL (live) or synthetic fixtures (mock)."""

import hashlib
import json
import uuid
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Protocol, cast

from sqlalchemy.orm import Session, sessionmaker

from phishdesk.api.schemas import CaseStatus, JobStateName, Source
from phishdesk.contracts import EvidenceV1, VerdictV1
from phishdesk.demo import fixture_exchange
from phishdesk.worker import store


class QueueUnavailable(RuntimeError):
    """The case is saved and queued, but the broker refused the job message."""


class IdempotencyConflict(ValueError):
    """The Idempotency-Key was already used for a different message."""


@dataclass(frozen=True)
class Submitted:
    case_id: uuid.UUID
    job_id: uuid.UUID
    state: JobStateName
    created: bool


@dataclass(frozen=True)
class CaseSnapshot:
    case_id: uuid.UUID
    source: Source
    created_at: datetime
    status: CaseStatus
    evidence: EvidenceV1 | None
    verdict: VerdictV1 | None


class CaseBackend(Protocol):
    def submit(self, raw: bytes, idempotency_key: str | None) -> Submitted: ...

    def get(self, case_id: uuid.UUID) -> CaseSnapshot | None: ...


def _submission_key(raw: bytes, idempotency_key: str | None) -> str:
    if idempotency_key is not None:
        return f"client:{idempotency_key}"
    return f"sha256:{hashlib.sha256(raw).hexdigest()}"


class LiveBackend:
    """Cases in PostgreSQL; parse jobs sent to the broker by `enqueue`."""

    def __init__(
        self, sessions: sessionmaker[Session], enqueue: Callable[[uuid.UUID], None]
    ) -> None:
        self.sessions = sessions
        self.enqueue = enqueue

    def submit(self, raw: bytes, idempotency_key: str | None) -> Submitted:
        key = _submission_key(raw, idempotency_key)
        with self.sessions.begin() as session:
            sub = store.submit_case(session, raw, submission_key=key)
            record = store.case_record(session, sub.case_id)
        if record is None:  # Deleted between the two statements; treat as unavailable.
            raise QueueUnavailable
        if not sub.created and record.raw_sha256 != hashlib.sha256(raw).hexdigest():
            raise IdempotencyConflict
        state = record.job.state
        # Re-send whenever the job is still queued: a broker failure on the first
        # attempt is then repaired by the client's retry. claim() drops duplicates.
        if state is store.JobState.QUEUED:
            try:
                self.enqueue(sub.job_id)
            except Exception as exc:
                raise QueueUnavailable from exc
        return Submitted(sub.case_id, sub.job_id, state.value, sub.created)

    def get(self, case_id: uuid.UUID) -> CaseSnapshot | None:
        with self.sessions.begin() as session:
            record = store.case_record(session, case_id)
        if record is None:
            return None
        job = record.job
        status = CaseStatus(
            case_id=record.case_id,
            job_id=job.job_id,
            state=job.state.value,
            attempts=job.attempts,
            max_attempts=job.max_attempts,
            error_code=job.error_code,
        )
        evidence = (
            EvidenceV1.model_validate_json(json.dumps(record.result))
            if record.result is not None
            else None
        )
        source = cast(Source, record.source)  # The database CHECK constraint holds the set.
        return CaseSnapshot(record.case_id, source, record.created_at, status, evidence, None)


FIXTURE_TIME = datetime(2026, 1, 1, tzinfo=UTC)
FIXTURE_SUCCEEDED = uuid.UUID("00000000-0000-4000-8000-000000000001")
FIXTURE_QUEUED = uuid.UUID("00000000-0000-4000-8000-000000000002")
FIXTURE_FAILED = uuid.UUID("00000000-0000-4000-8000-000000000003")
_MOCK_NAMESPACE = uuid.UUID("6f1d2c1e-3b7a-4c55-9a1e-6e1d0c3a7b21")


def _fixture(
    case_id: uuid.UUID, state: JobStateName, attempts: int, code: str | None
) -> CaseSnapshot:
    evidence, verdict = fixture_exchange() if state == "succeeded" else (None, None)
    status = CaseStatus(
        case_id=case_id,
        job_id=uuid.uuid5(_MOCK_NAMESPACE, f"job:{case_id}"),
        state=state,
        attempts=attempts,
        max_attempts=3,
        error_code=code,
    )
    return CaseSnapshot(case_id, "synthetic", FIXTURE_TIME, status, evidence, verdict)


def fixture_cases() -> dict[uuid.UUID, CaseSnapshot]:
    """One case per state React must render: succeeded, queued and failed."""
    return {
        FIXTURE_SUCCEEDED: _fixture(FIXTURE_SUCCEEDED, "succeeded", 1, None),
        FIXTURE_QUEUED: _fixture(FIXTURE_QUEUED, "queued", 0, None),
        FIXTURE_FAILED: _fixture(FIXTURE_FAILED, "failed", 3, "job.exception"),
    }


class MockBackend:
    """Synthetic fixtures only. No database, broker, parsing or real case data.

    Submissions are acknowledged and stay queued; nothing is parsed or stored on disk.
    """

    MAX_SUBMISSIONS = 100

    def __init__(self) -> None:
        self.fixtures = fixture_cases()
        self.submitted: OrderedDict[uuid.UUID, CaseSnapshot] = OrderedDict()

    def submit(self, raw: bytes, idempotency_key: str | None) -> Submitted:
        case_id = uuid.uuid5(_MOCK_NAMESPACE, _submission_key(raw, idempotency_key))
        created = case_id not in self.submitted
        if created:
            self.submitted[case_id] = _fixture(case_id, "queued", 0, None)
            while len(self.submitted) > self.MAX_SUBMISSIONS:
                self.submitted.popitem(last=False)
        snapshot = self.submitted[case_id]
        return Submitted(case_id, snapshot.status.job_id, "queued", created)

    def get(self, case_id: uuid.UUID) -> CaseSnapshot | None:
        return self.fixtures.get(case_id) or self.submitted.get(case_id)
