"""Reporter reply: hostile content from a reported message must come out inert."""

import re
from uuid import UUID

import pytest

from phishdesk.api.reply import MAX_REPLY_CHARS, build_reply, sanitise
from phishdesk.contracts import EvidenceV1, VerdictV1
from phishdesk.contracts.v1 import Reason

CASE = UUID("00000000-0000-4000-8000-0000000000aa")
# Anything a mail client could auto-link: a scheme, or a dot/at between word characters.
LINKABLE = re.compile(
    r"(?i)(https?|ftp|javascript|data|mailto|file)\s*:|\w[.\u3002\uff0e\uff61]\w|\w@\w"
)


def evidence(subject: str) -> EvidenceV1:
    return EvidenceV1(
        case_id=CASE, source="synthetic", subject=subject, body_text="", from_address="a@b.test"
    )


def verdict(*reasons: str, uncertainty: tuple[str, ...] = ()) -> VerdictV1:
    return VerdictV1(
        case_id=CASE,
        label="Dangerous",
        confidence=0.91,
        reasons=tuple(Reason(summary=r, evidence_refs=("message.subject",)) for r in reasons),
        uncertainty=uncertainty,
    )


@pytest.mark.parametrize(
    "hostile",
    [
        "Verify at https://evil.test/login now",
        "HTTPS://EVIL.TEST/x",
        "<a href='https://evil.test'>click</a>",
        "javascript:alert(1)",
        "data:text/html;base64,PHNjcmlwdD4=",
        "Visit www.evil.test or evil.test",
        "https://paypal.test@evil.test/login",
        "mail security@evil.test",
        "fullwidth evil\uff0etest and ideographic evil\u3002test",
        "http://192.0.2.7/pay",
        "bidi \u202egnp.exe and zero\u200bwidth evil.\u200btest",
        "line\r\nBcc: injected\x00",
    ],
)
def test_hostile_text_is_not_linkable(hostile: str) -> None:
    out = sanitise(hostile, 300)
    assert not LINKABLE.search(out), out
    assert "<" not in out and ">" not in out
    assert not re.search("[\x00-\x1f\u200b-\u200f\u202a-\u202e\u2066-\u2069]", out)


def test_defanged_form_stays_readable() -> None:
    out = sanitise("Sign in at https://secure-paypal.test/login", 300)
    assert out == "Sign in at hxxps[:]//secure-paypal[.]test/login"


def test_long_values_are_capped() -> None:
    assert len(sanitise("x" * 5000, 200)) == 200


def test_reply_for_each_state() -> None:
    assert "waiting for analysis" in build_reply("queued", None, None)
    assert "(not available yet)" in build_reply("running", None, None)
    assert "security analyst" in build_reply("failed", None, None)
    assert "verdict is not available" in build_reply("succeeded", evidence("Hello"), None)


def test_reply_sanitises_subject_reasons_and_uncertainty() -> None:
    text = build_reply(
        "succeeded",
        evidence("Urgent: reset at https://evil.test/r <b>now</b>"),
        verdict("Link to login.evil.test", uncertainty=("Sender ceo@evil.test unverified",)),
    )
    assert "Result: Dangerous (confidence 91%)" in text
    for line in text.splitlines():
        if line.startswith(("Reported subject", "- ")):
            assert not LINKABLE.search(line), line
    assert "<b>" not in text


def test_reply_bounds_lines_and_length() -> None:
    many = tuple(f"reason {i} " + "y" * 400 for i in range(30))
    text = build_reply("succeeded", evidence("s" * 999), verdict(*many))
    assert len(text) <= MAX_REPLY_CHARS
    assert "...and 20 more" in text


def test_markup_is_removed_not_just_neutralised() -> None:
    assert sanitise("<b>Pay</b> <i>now</i>", 100) == "Pay now"
    assert sanitise("1 < 2 and 3 >= 2", 100) == "1 ( 2 and 3 )= 2"


def test_comparisons_keep_their_meaning() -> None:
    out = sanitise("score < 0.5 and > 0.2 <!-- hidden --> <script>x</script>", 200)
    assert out.startswith("score ( 0[.]5 and ) 0[.]2")
    assert "script" not in out.replace("x", "") and "hidden" not in out
