"""Reporter reply: plain text, with hostile content made inert.

Everything taken from a reported message (subject, reasons, uncertainty) is
untrusted. It is normalised, stripped of markup and invisible characters, and
defanged so no mail client can turn a link, domain or address into a clickable link.
"""

import re
import unicodedata

from phishdesk.api.schemas import JobStateName
from phishdesk.contracts import EvidenceV1, VerdictV1

MAX_REPLY_CHARS = 4000
MAX_SUBJECT_CHARS = 200
MAX_LINE_CHARS = 300
MAX_LINES = 10

# Dots that browsers treat as label separators in domain names.
_DOT_LOOKALIKES = str.maketrans({"\u3002": ".", "\uff0e": ".", "\uff61": "."})
# Bidi overrides/isolates, zero-width characters, soft hyphen, BOM.
_INVISIBLE = re.compile("[\u00ad\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]")
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")
# Only what looks like markup (`<b>`, `</a>`, `<!-- -->`), so "1 < 2 and 3 > 2" survives.
_TAG = re.compile(r"<(?:/?[A-Za-z][^<>]{0,1000}|!--[^<>]{0,1000}--)>")
_SCHEME = re.compile(
    r"(?i)\b(https?|ftp|javascript|data|vbscript|file|mailto|tel|sms|blob|wss?)\s*:"
)
_SCHEME_NAMES = {"http": "hxxp", "https": "hxxps", "ftp": "fxp"}
_DOT = re.compile(r"(?<=\w)\.(?=\w)")


def _defang_scheme(match: re.Match[str]) -> str:
    name = match.group(1)
    return _SCHEME_NAMES.get(name.lower(), name) + "[:]"


def sanitise(value: str, limit: int) -> str:
    """One line of inert plain text, at most `limit` characters."""
    text = unicodedata.normalize("NFKC", value).translate(_DOT_LOOKALIKES)
    text = _INVISIBLE.sub("", text)
    text = _CONTROL.sub(" ", text)
    text = _TAG.sub(" ", text)
    text = text.replace("<", "(").replace(">", ")")
    text = _SCHEME.sub(_defang_scheme, text)
    text = _DOT.sub("[.]", text).replace("@", "[@]")
    text = " ".join(text.split())
    return text if len(text) <= limit else text[: limit - 1].rstrip() + "\u2026"


def _bullets(items: tuple[str, ...]) -> list[str]:
    lines = [f"- {sanitise(item, MAX_LINE_CHARS)}" for item in items[:MAX_LINES]]
    if len(items) > MAX_LINES:
        lines.append(f"- ...and {len(items) - MAX_LINES} more")
    return lines


def _status_line(state: JobStateName, verdict: VerdictV1 | None) -> str:
    if verdict is not None:
        return "Analysed"
    if state == "failed":
        return "Automatic analysis could not finish. A security analyst will review it."
    if state == "succeeded":
        return "Parsed. A verdict is not available yet."
    return "Received and waiting for analysis."


def build_reply(state: JobStateName, evidence: EvidenceV1 | None, verdict: VerdictV1 | None) -> str:
    subject = sanitise(evidence.subject, MAX_SUBJECT_CHARS) if evidence else ""
    lines = [
        "PhishDesk received your report.",
        "",
        f"Reported subject: {subject or '(not available yet)'}",
        f"Status: {_status_line(state, verdict)}",
    ]
    if verdict is not None:
        lines.append(f"Result: {verdict.label} (confidence {round(verdict.confidence * 100)}%)")
        lines += ["", "Why:", *_bullets(tuple(r.summary for r in verdict.reasons))]
        if verdict.uncertainty:
            lines += ["", "Not yet certain:", *_bullets(verdict.uncertainty)]
    lines += [
        "",
        "Do not click links, open attachments or reply to the reported message.",
        "Any links or addresses above are shown in a form that cannot be clicked.",
    ]
    text = "\n".join(lines)
    return text if len(text) <= MAX_REPLY_CHARS else text[: MAX_REPLY_CHARS - 1] + "\u2026"
