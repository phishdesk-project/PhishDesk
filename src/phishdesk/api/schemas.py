"""Case API response models. They wrap the shared v1 contracts and never change them."""

from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from phishdesk.contracts import EvidenceV1, VerdictV1

JobStateName = Literal["queued", "running", "succeeded", "failed"]
Source = Literal["synthetic", "imap", "gmail", "graph"]


class ApiModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class CaseCreated(ApiModel):
    case_id: UUID
    job_id: UUID
    state: JobStateName
    case_url: str
    status_url: str
    reply_url: str


class CaseStatus(ApiModel):
    case_id: UUID
    job_id: UUID
    state: JobStateName
    attempts: int = Field(ge=0)
    max_attempts: int = Field(ge=1)
    # A static code such as "job.exception"; never exception or message text.
    error_code: str | None


class CaseView(ApiModel):
    case_id: UUID
    source: Source
    created_at: datetime
    status: CaseStatus
    # Untrusted message content: render as text, never as HTML.
    evidence: EvidenceV1 | None
    # None until a verdict producer (A06) exists for live cases.
    verdict: VerdictV1 | None


class ReporterReply(ApiModel):
    case_id: UUID
    content_type: Literal["text/plain"] = "text/plain"
    text: str = Field(max_length=4000)


class Problem(ApiModel):
    """RFC 9457 problem details. `code` is static; no request or message content."""

    type: str = "about:blank"
    title: str
    status: int
    code: str
