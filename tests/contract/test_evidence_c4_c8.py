"""ADR 0004 decisions C4-C8: new Evidence fields, structured missing evidence, Safe rule."""

import json
from uuid import UUID

import pytest
from pydantic import ValidationError

from phishdesk.contracts import EvidenceV1, VerdictV1, validate_exchange
from phishdesk.contracts.v1 import AuthenticationSignal, Finding, MissingEvidence, Reason
from phishdesk.demo import fixture_exchange
from phishdesk.parsing import ParseLimits
from phishdesk.parsing._worker import parse

CASE = UUID("00000000-0000-4000-8000-0000000000c4")


def evidence(**fields):
    base = {
        "case_id": CASE,
        "source": "synthetic",
        "subject": "Lab",
        "body_text": "Lab",
        "from_address": "lab@fablebank.test",
    }
    return EvidenceV1(**(base | fields))


def verdict(label, *refs, uncertainty=()):
    return VerdictV1(
        case_id=CASE,
        label=label,
        confidence=0.5,
        reasons=(Reason(summary="Synthetic reason", evidence_refs=refs),),
        uncertainty=uncertainty,
    )


def auth(result, provenance="trusted_ingress"):
    return AuthenticationSignal(
        id="auth.spf", mechanism="spf", result=result, provenance=provenance
    )


# --- C4: recipient address ---


def test_recipient_is_optional_and_round_trips():
    assert evidence().to_address is None
    value = evidence(to_address="user@example.test")
    assert EvidenceV1.model_validate_json(value.model_dump_json()) == value


def test_recipient_can_be_cited_only_when_present():
    validate_exchange(
        evidence(to_address="user@example.test"), verdict("Suspicious", "recipient.to_address")
    )
    with pytest.raises(ValueError, match="unknown evidence"):
        validate_exchange(evidence(), verdict("Suspicious", "recipient.to_address"))


def test_recipient_reference_cannot_be_shadowed():
    with pytest.raises(ValidationError, match="reserved"):
        evidence(links=({"id": "recipient.to_address", "value": "https://a.test"},))


# --- C5 and C6: link display text and attachment type ---


def test_link_display_text_and_attachment_type_are_optional_untrusted_text():
    value = evidence(
        links=({"id": "link.1", "value": "https://a.test", "display_text": "https://bank.test"},),
        attachments=(
            {
                "id": "attachment.1",
                "filename": "a.html",
                "size_bytes": 1,
                "content_type": "text/html",
            },
        ),
    )
    assert value.links[0].display_text == "https://bank.test"
    assert value.attachments[0].content_type == "text/html"
    assert (
        evidence(links=({"id": "link.1", "value": "https://a.test"},)).links[0].display_text is None
    )


@pytest.mark.parametrize("field", ["display_text", "content_type"])
def test_new_text_fields_are_bounded(field):
    payload = evidence(
        links=({"id": "link.1", "value": "https://a.test"},),
        attachments=({"id": "attachment.1", "filename": "a", "size_bytes": 1},),
    ).model_dump(mode="json")
    target = payload["links"][0] if field == "display_text" else payload["attachments"][0]
    for bad in ("", "x" * 2001):
        target[field] = bad
        with pytest.raises(ValidationError):
            EvidenceV1.model_validate_json(json.dumps(payload))


# --- C7: machine-readable missing evidence ---


def test_missing_evidence_items_are_code_and_detail():
    value = evidence(
        missing_evidence=(
            MissingEvidence(code="sandbox.timeout", detail="Sandbox did not finish"),
            MissingEvidence(code="authentication.not_checked"),
        )
    )
    assert value.missing_codes == ("sandbox.timeout", "authentication.not_checked")
    assert EvidenceV1.model_validate_json(value.model_dump_json()) == value


@pytest.mark.parametrize(
    "items",
    [
        ["Authentication has not run"],  # The pre-C7 free-text form is rejected.
        [{"code": "has spaces"}],
        [{"code": ""}],
        [{"code": "sandbox.timeout", "extra": 1}],
        [{"code": "sandbox.timeout"}, {"code": "sandbox.timeout", "detail": "again"}],
    ],
    ids=["free_text", "spaces", "empty", "extra_field", "duplicate"],
)
def test_malformed_missing_evidence_rejected(items):
    payload = evidence().model_dump(mode="json")
    payload["missing_evidence"] = items
    with pytest.raises(ValidationError):
        EvidenceV1.model_validate_json(json.dumps(payload))


def test_committed_fixture_uses_codes():
    assert fixture_exchange()[0].missing_codes == ("authentication.not_checked", "sandbox.not_run")


# --- C8: unknown or unchecked results never support Safe ---


@pytest.mark.parametrize(
    "signal",
    [
        auth("unknown"),
        auth("not_checked"),
        auth("not_checked", "not_checked"),
        auth("pass", "unverified_header"),  # Anyone can write this header.
    ],
    ids=["unknown", "not_checked", "never_checked", "unverified_pass"],
)
def test_safe_cannot_cite_unknown_authentication(signal):
    value = evidence(authentication=(signal,))
    with pytest.raises(ValueError, match="Safe verdict cannot cite"):
        validate_exchange(value, verdict("Safe", "auth.spf"))
    # The same citation is fine when it supports a non-Safe label.
    validate_exchange(value, verdict("Suspicious", "auth.spf"))


def test_safe_cannot_cite_a_finding_built_on_unknown_results():
    first = Finding(
        id="finding.1",
        check="lab",
        severity="Safe",
        confidence=0.5,
        detail="Relies on SPF",
        evidence_refs=("auth.spf",),
    )
    second = first.model_copy(update={"id": "finding.2", "evidence_refs": ("finding.1",)})
    value = evidence(authentication=(auth("unknown"),), findings=(first, second))
    for ref in ("finding.1", "finding.2"):
        with pytest.raises(ValueError, match="Safe verdict cannot cite"):
            validate_exchange(value, verdict("Safe", ref))


def test_safe_is_still_allowed_with_listed_uncertainty():
    value = evidence(
        authentication=(auth("pass"),),
        missing_evidence=(MissingEvidence(code="sandbox.not_run"),),
    )
    validate_exchange(value, verdict("Safe", "auth.spf", uncertainty=("sandbox.not_run",)))
    validate_exchange(value, verdict("Safe", "message.subject", uncertainty=("sandbox.not_run",)))


# --- Parser produces the new fields ---


def parsed(raw: bytes) -> EvidenceV1:
    return parse(raw, CASE, ParseLimits())


HEAD = b"From: lab@fablebank.test\r\nTo: user@example.test\r\nSubject: Lab\r\n"


def html(body: bytes) -> EvidenceV1:
    return parsed(HEAD + b"Content-Type: text/html\r\n\r\n" + body)


def test_parser_records_recipient_and_rejects_duplicate_to():
    assert parsed(HEAD + b"\r\nLab").to_address == "user@example.test"
    duplicate = parsed(HEAD + b"To: other@example.test\r\n\r\nLab")
    assert "parser.header_duplicate" in duplicate.missing_codes


def test_parser_records_link_display_text():
    value = html(
        b'<p>See <a href="https://a.test/x"><b>https://bank.test</b>\n login</a> now.</p>'
        b'<a href="https://a.test/x">second text</a><a href="https://b.test/">  </a>'
    )
    assert [(x.value, x.display_text) for x in value.links] == [
        ("https://a.test/x", "https://bank.test login"),  # First text wins.
        ("https://bank.test", None),  # A URL in visible text is also kept as a link.
        ("https://b.test/", None),
    ]


def test_parser_bounds_link_display_text():
    value = html(b'<a href="https://a.test/">' + b"x" * 5000 + b"</a>")
    assert value.links[0].display_text == "x" * 2000
    assert "parser.link_text_bytes" in value.missing_codes


def test_unclosed_anchor_still_records_text():
    assert html(b'<a href="https://a.test/">open').links[0].display_text == "open"


def test_parser_records_declared_attachment_type():
    raw = (
        HEAD + b'Content-Type: multipart/mixed; boundary="b"\r\n\r\n'
        b"--b\r\nContent-Type: text/plain\r\n\r\nLab\r\n"
        b"--b\r\nContent-Type: text/html\r\n"
        b'Content-Disposition: attachment; filename="a.html"\r\n\r\n'
        b"<p>x</p>\r\n--b--\r\n"
    )
    assert [a.content_type for a in parsed(raw).attachments] == ["text/html"]
