"""Draft v1 contracts, requiring both owners' review before implementation use."""

from typing import Annotated, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, model_validator

Text = Annotated[str, Field(min_length=1, max_length=2000)]
Identifier = Annotated[str, Field(min_length=1, max_length=200, pattern=r"^[A-Za-z0-9_.:-]+$")]
Probability = Annotated[float, Field(ge=0, le=1, allow_inf_nan=False)]
Risk = Literal["Safe", "Suspicious", "Dangerous"]
# Fixed references to message fields; evidence items may not reuse these ids.
RESERVED_REFS = frozenset({"message.subject", "message.body_text", "sender.from_address"})
RECIPIENT_REF = "recipient.to_address"
UNKNOWN_RESULTS = frozenset({"unknown", "not_checked"})


class Contract(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


class EvidenceItem(Contract):
    id: Identifier


class Finding(EvidenceItem):
    id: Identifier
    check: Identifier
    severity: Risk
    confidence: Probability
    detail: Text
    evidence_refs: Annotated[tuple[Identifier, ...], Field(min_length=1, max_length=30)]


class AuthenticationSignal(EvidenceItem):
    id: Identifier
    mechanism: Literal["spf", "dkim", "dmarc"]
    result: Literal["pass", "fail", "unknown", "not_checked"]
    provenance: Literal["trusted_ingress", "unverified_header", "not_checked"]


class Link(EvidenceItem):
    id: Identifier
    # Untrusted text only: this type does not resolve or visit a URL.
    value: Annotated[str, Field(min_length=1, max_length=4096)]
    # Untrusted text the message showed for the link (C5); never resolved either.
    display_text: Text | None = None


class Attachment(EvidenceItem):
    id: Identifier
    filename: Annotated[str, Field(min_length=1, max_length=255)]
    size_bytes: Annotated[int, Field(ge=0)]
    sha256: Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")] | None = None
    # Declared MIME type from the message (C6). Untrusted: the content is not sniffed.
    content_type: Annotated[str, Field(min_length=1, max_length=255)] | None = None


class SandboxArtifact(EvidenceItem):
    id: Identifier
    kind: Literal["screenshot", "redirect", "form", "resource"]
    summary: Text


class MissingEvidence(Contract):
    """A check that did not run or did not finish (C7), e.g. ``sandbox.timeout``."""

    code: Identifier
    detail: Text | None = None


class EvidenceV1(Contract):
    schema_version: Literal["evidence.v1"] = "evidence.v1"
    case_id: UUID
    source: Literal["synthetic", "imap", "gmail", "graph"]
    subject: Annotated[str, Field(max_length=1000)]
    body_text: Annotated[str, Field(max_length=100000)]
    from_address: Annotated[str, Field(max_length=1000)]
    reply_to: Annotated[str, Field(max_length=1000)] | None = None
    # Personal data (C4): C08 redaction and retention must cover it.
    to_address: Annotated[str, Field(max_length=1000)] | None = None
    authentication: Annotated[tuple[AuthenticationSignal, ...], Field(max_length=3)] = ()
    links: Annotated[tuple[Link, ...], Field(max_length=200)] = ()
    attachments: Annotated[tuple[Attachment, ...], Field(max_length=100)] = ()
    sandbox_artifacts: Annotated[tuple[SandboxArtifact, ...], Field(max_length=200)] = ()
    sandbox_state: Literal["not_run", "succeeded", "failed", "timeout"] = "not_run"
    findings: Annotated[tuple[Finding, ...], Field(max_length=200)] = ()
    missing_evidence: Annotated[tuple[MissingEvidence, ...], Field(max_length=100)] = ()

    @property
    def missing_codes(self) -> tuple[str, ...]:
        return tuple(item.code for item in self.missing_evidence)

    def reference_ids(self) -> set[str]:
        """Every id a Finding or Reason may cite."""
        ids = set(RESERVED_REFS) | {x.id for x in self._items()}
        if self.to_address is not None:
            ids.add(RECIPIENT_REF)
        return ids

    def _items(self) -> tuple[EvidenceItem, ...]:
        return (
            *self.authentication,
            *self.links,
            *self.attachments,
            *self.sandbox_artifacts,
            *self.findings,
        )

    @model_validator(mode="after")
    def unique_evidence(self) -> "EvidenceV1":
        ids = [x.id for x in self._items()]
        reserved = RESERVED_REFS | {RECIPIENT_REF}
        if len(ids) != len(set(ids)) or reserved.intersection(ids):
            raise ValueError("Evidence IDs must be unique and not shadow reserved references")
        if self.sandbox_artifacts and self.sandbox_state != "succeeded":
            raise ValueError("Sandbox artefacts require a successful job")
        known = self.reference_ids()
        for finding in self.findings:
            if not set(finding.evidence_refs) <= known - {finding.id}:
                raise ValueError("Finding refers to unknown or self evidence")
        if len(self.missing_codes) != len(set(self.missing_codes)):
            raise ValueError("Missing-evidence codes must be unique")
        return self

    def unknown_ids(self) -> set[str]:
        """Ids of unknown or unchecked results, and of findings that rely on them.

        A result not observed at trusted ingress counts as unknown: anyone can write
        an Authentication-Results header into a message they send.
        """
        unknown = {
            a.id
            for a in self.authentication
            if a.result in UNKNOWN_RESULTS or a.provenance != "trusted_ingress"
        }
        changed = True
        while changed:
            changed = False
            for finding in self.findings:
                if finding.id not in unknown and unknown.intersection(finding.evidence_refs):
                    unknown.add(finding.id)
                    changed = True
        return unknown


class Reason(Contract):
    summary: Text
    evidence_refs: Annotated[tuple[Identifier, ...], Field(min_length=1, max_length=30)]


class ModelSignal(Contract):
    model_id: Identifier
    model_version: Text
    score: Probability


class VerdictV1(Contract):
    schema_version: Literal["verdict.v1"] = "verdict.v1"
    case_id: UUID
    label: Risk
    confidence: Probability
    reasons: Annotated[tuple[Reason, ...], Field(min_length=1, max_length=30)]
    uncertainty: Annotated[tuple[Text, ...], Field(max_length=100)]
    model_signals: Annotated[tuple[ModelSignal, ...], Field(max_length=20)] = ()
    injection_flags: Annotated[tuple[Text, ...], Field(max_length=100)] = ()


class ActionTarget(Contract):
    provider: Literal["gmail", "graph"]
    mailbox_id: Identifier
    message_ids: Annotated[tuple[Identifier, ...], Field(min_length=1, max_length=100)]

    @model_validator(mode="after")
    def unique_targets(self) -> "ActionTarget":
        if len(self.message_ids) != len(set(self.message_ids)):
            raise ValueError("Duplicate target message IDs")
        return self


class ActionRequestV1(Contract):
    schema_version: Literal["action-request.v1"] = "action-request.v1"
    request_id: UUID
    case_id: UUID
    action: Literal["quarantine", "restore"]
    targets: Annotated[tuple[ActionTarget, ...], Field(min_length=1, max_length=10)]
    reason: Text
    risk: Literal["Suspicious", "Dangerous"]
    approval_required: Literal[True] = True
    rollback_description: Text
    # No approved/execute field: authorisation belongs to a future backend state machine.


def validate_exchange(evidence: EvidenceV1, verdict: VerdictV1) -> None:
    """Check identity, reference integrity and a minimum deterministic risk floor."""
    if evidence.case_id != verdict.case_id:
        raise ValueError("Case identity mismatch")
    known = evidence.reference_ids()
    if any(not set(reason.evidence_refs) <= known for reason in verdict.reasons):
        raise ValueError("Verdict refers to unknown evidence")
    risk_order = {"Safe": 0, "Suspicious": 1, "Dangerous": 2}
    floor = max((risk_order[f.severity] for f in evidence.findings), default=0)
    if risk_order[verdict.label] < floor:
        raise ValueError("Verdict lowered deterministic risk floor")
    if evidence.missing_evidence and not verdict.uncertainty:
        raise ValueError("Missing evidence requires visible uncertainty")
    # C8: an unknown or unchecked result never supports a Safe verdict.
    if verdict.label == "Safe":
        unknown = evidence.unknown_ids()
        if any(unknown.intersection(reason.evidence_refs) for reason in verdict.reasons):
            raise ValueError("A Safe verdict cannot cite unknown or unchecked evidence")
