# 0004 – Evidence, Verdict and ActionRequest v1

**Status:** Proposed. Both owners must review and record a choice for every item below.
**Date:** 2026-12-14
**Proposed by:** Rishitha (AI/ML)
**Reviewer:** Darshan (Cybersecurity/backend)
**Related issue:** S02 #7

## Context

S02 asks both owners to agree the three shared contracts before Month 2 builds on
them. The drafts are in `src/phishdesk/contracts/v1.py`, with generated JSON Schemas
in `contracts/v1/`, synthetic fixtures in `examples/fixtures/` and contract tests in
`tests/contract/`. [contracts.md](../contracts.md) describes them.

| Contract | Direction | Producer | Consumer |
| --- | --- | --- | --- |
| Evidence v1 | Cyber → AI | Darshan | Rishitha |
| Verdict v1 | AI → API | Rishitha | Darshan |
| ActionRequest v1 | Campaign → Cyber | Darshan | Darshan (backend) |

Once v1 is frozen, a breaking change needs a new version, migration fixtures and
both owners' review. This record therefore collects every change either owner wants
**before** the freeze. **Nothing here is agreed until both owners write their
choice in the Decision column.**

## Review of the draft against S02

| S02 criterion | Where the draft meets it | Darshan | Rishitha |
| --- | --- | --- | --- |
| Both owners review versioned Pydantic models, JSON Schemas and fixtures | `contracts/v1.py`, `contracts/v1/*.schema.json`, `examples/fixtures/*.json`; drift checked by `scripts/export_contracts.py --check` | Reviewed, 2026-12-14 | Reviewed, 2026-12-14 |
| Evidence includes missing states | `AuthenticationSignal.result` (`unknown`, `not_checked`), `provenance`, `sandbox_state`, `missing_evidence` | Reviewed, 2026-12-14 | Reviewed, 2026-12-14 |
| Verdict has grounded reasons | Every `Reason` cites at least one evidence id; `validate_exchange` rejects unknown ids | Reviewed, 2026-12-14 | Reviewed, 2026-12-14 |
| Verdict has uncertainty | `uncertainty`; required whenever Evidence lists missing evidence | Reviewed, 2026-12-14 | Reviewed, 2026-12-14 |
| Verdict has injection flags | `injection_flags` | Reviewed, 2026-12-14 | Reviewed, 2026-12-14 |
| ActionRequest is a proposal only, with scope, approval requirement and rollback | `targets` bounded by provider, mailbox and message ids; `approval_required` fixed to `true`; `rollback_description` required; no approve or execute field | Reviewed, 2026-12-14 | Reviewed, 2026-12-14 |
| No LLM can authorise execution | No authorisation field in Verdict or ActionRequest; `test_verdict_carries_no_authorisation`, `test_action_is_scoped_proposal_never_authorisation` | Reviewed, 2026-12-14 | Reviewed, 2026-12-14 |
| Deterministic risk floor | `validate_exchange` rejects a Verdict below the highest finding severity | Reviewed, 2026-12-14 | Reviewed, 2026-12-14 |

Each owner writes "Reviewed" and a date in their column, or a note if a row needs work.

## Decisions before freezing

C1–C3 change Verdict (produced by Rishitha). C4–C7 change Evidence (produced by
Darshan). C8–C10 are joint questions. Rows marked *non-breaking* only add optional
fields.

| # | Item | Options | Recommended default | Decision (both initial) |
| --- | --- | --- | --- | --- |
| C1 | Model signal status | Keep score only · add status | **Add `ModelSignal.status`: `ok`, `not_run`, `timeout`, `invalid_output`, `error`; `score` required only when `ok`.** The LLM is optional under the rules-first decision (docs/ml/llm-feasibility.md), and the feasibility harness met every one of these states. Without a status, a missing model result is indistinguishable from a low score. | Darshan: agree with default (2026-12-14) · Rishitha: agree with default|
| C2 | Origin of each reason | Keep as is · add origin | **Add `Reason.origin`: `check` or `model`, plus `model_id` when `model`.** contracts.md says model output must not be trusted as deterministic evidence; the Verdict should show which reasons came from a model. | Darshan: agree with default (2026-12-14) · Rishitha: agree with default|
| C3 | Meaning of `confidence` | Probability the label is correct · probability of phishing | **Probability that `label` is correct**, documented in contracts.md. Month 5 calibration measures exactly this. | Darshan: agree with default (2026-12-14) · Rishitha: agree with default|
| C4 | Recipient address (*non-breaking*) | Omit · add optional `to` | **Add optional `to_address`.** "Sender domain differs from recipient's domain" was one of the evidence lines that raised the 3B model from 7/20 to 16/20 correct in feasibility round 2. | Darshan: agree with default (2026-12-14); `to_address` is personal data, so C08 redaction and retention must cover it · Rishitha: agree with default|
| C5 | Link display text (*non-breaking*) | Omit · add optional `display_text` | **Add optional `Link.display_text`.** Link text that does not match the real target is a common phishing cue. The value stays untrusted text; nothing is resolved or visited. | Darshan: agree with default (2026-12-14) · Rishitha: agree with default|
| C6 | Attachment type (*non-breaking*) | Omit · add optional `content_type` | **Add optional `Attachment.content_type`** (declared type, untrusted). HTML attachments are a frequent lure. | Darshan: agree with default (2026-12-14) · Rishitha: agree with default|
| C7 | Machine-readable missing evidence | Free text · `{code, detail}` | **Items become `{code, detail}`**, with `code` an identifier such as `authentication.not_checked` or `sandbox.timeout`. The analyser can then tell which check is missing instead of parsing text. | Darshan: agree with default (2026-12-14) · Rishitha: agree with default|
| C8 | Safe with missing evidence | Allow if uncertainty listed (current) · forbid Safe when key checks are missing · forbid Safe reasons citing unknown results | **Forbid Safe reasons that cite an `unknown` or `not_checked` item,** enforced in `validate_exchange`; Safe is otherwise allowed with listed uncertainty. Follows the project rule that unknown lookups never mean safe, without making every case with a skipped check Suspicious. | Darshan: agree with default (2026-12-14) · Rishitha: agree with default|
| C9 | Injection flags | Free text · `{code, evidence_ref}` and a risk floor | **Flags become `{code, evidence_ref}`, and any flag raises the floor to Suspicious** in `validate_exchange`. An email carrying instructions aimed at the analyser is suspicious in itself, and the flag should point to where the text was found. | Darshan: agree with default (2026-12-14) · Rishitha: agree with default|
| C10 | Intent on Verdict (*non-breaking*) | Omit · optional `category` and `tactics` | **Add optional `category` and `tactics`**, using the dataset taxonomy (docs/decisions/0001-label-taxonomy.md). They explain verdicts in the analyst UI and allow per-category evaluation in Month 5. | Darshan: agree with default (2026-12-14) · Rishitha: agree with default|

For each row, write "agree with default", "keep as is", or your own choice, with the date.

## Closing S02

1. Both owners complete the review table and the Decision column (this record).
2. Agreed changes are implemented in short PRs, each reviewed by the other owner:
   Verdict changes (C1–C3, C10) by Rishitha; Evidence changes (C4–C7) by Darshan;
   C8 and C9 by whoever owns `validate_exchange` changes, agreed in review.
   Each PR updates `src/phishdesk/contracts/v1.py`, regenerates schemas and fixtures
   with `python scripts/export_contracts.py`, and adds contract tests for the new
   rules, including failure and unknown states.
3. The last of those PRs changes this record's status to **Accepted**, marks
   [contracts.md](../contracts.md) as **frozen v1** with the date, and closes #7.

If both owners choose "keep as is" for every row, step 2 is skipped and the PR that
records the decisions closes #7.

## Consequences

- After the freeze, any breaking change creates v2 with migration fixtures and
  compatibility notes; v1 stays readable.
- No contract field authorises an action, whatever is decided here. ActionRequest
  remains a proposal that requires approval outside the model.
- Schema validity does not prove that evidence is true or that an action is safe;
  the semantic checks in `validate_exchange` and the backend's approval flow remain
  required.
