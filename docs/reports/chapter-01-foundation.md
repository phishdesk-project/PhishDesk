# Chapter 1 – Foundation (v0.0, Month 1)

**Status:** Draft for S01 #6. Both owners review before the Month 1 gate closes.
**Date:** 2026-12-14
**Lead:** Darshan · **Reviewer:** Rishitha

## Gate

The v0.0 Foundation gate asks for: sandbox and local LLM feasibility recorded; a
schema-valid synthetic end-to-end exchange; blockers recorded.

| Gate item | State | Evidence |
| --- | --- | --- |
| Sandbox feasibility recorded | Met for offline feasibility | C04, [c04-final-assessment.md](c04-final-assessment.md) |
| Local LLM feasibility recorded | **Not met** | A03 #5 is open |
| Schema-valid synthetic end-to-end exchange | Partly met | Contract round-trip test (#109); S02 #7 and A04 #10 still open |
| Blockers recorded | Met by this chapter | Section below |

**Verdict: the gate is not yet passed.** All four Cybersecurity tasks are closed,
with two follow-ups open (B5, B6). The AI/ML track and the shared contract task
have open items, listed below.

## What Month 1 delivered

| Task | Issue | State | Evidence |
| --- | --- | --- | --- |
| C01 FastAPI, logging, CI, Compose | #1 | Closed | [c01-verification.md](c01-verification.md) |
| C02 Bounded defensive MIME parser | #8 | Closed | [c02-verification.md](c02-verification.md) |
| C03 Deterministic sender and URL checks | #9 | Closed | [c03-verification.md](c03-verification.md) |
| C04 Mailbox-access and sandbox feasibility | #2 | Closed | [c04-final-assessment.md](c04-final-assessment.md) |
| A01 Labelled data and synthetic corpus | #3 | Closed | PR #106, [composition.md](../data/composition.md), [0001-label-taxonomy.md](../decisions/0001-label-taxonomy.md) |
| A02 TF-IDF logistic baseline | #4 | Open, PR #114 approved | PR #114 |
| A03 Local LLM feasibility and fallback | #5 | Open | – |
| A04 Fake analyser and contract fixtures | #10 | Open | – |
| S01 Ownership, decisions, Month 1 gate | #6 | Open | This chapter, [0003-ownership-and-project-agreement.md](../decisions/0003-ownership-and-project-agreement.md) |
| S02 Evidence, Verdict, ActionRequest v1 | #7 | Open | [contracts.md](../contracts.md), round-trip test #109 |

Also merged during Month 1 work, ahead of plan: C06 case persistence and
idempotent jobs (PR #113, Month 2 task).

### Key results

- **Parser (C02):** 20/20 synthetic `.eml` fixtures pass with hard size, depth and
  time budgets. No OS memory sandbox is claimed.
- **Checks (C03):** Reply-To mismatch, lookalike, URL structure and offline
  domain-age checks return evidence, severity and confidence. Spoofed
  authentication headers cannot establish trust. No SPF/DKIM/DMARC verification yet.
- **Feasibility (C04):** GO for owned-file offline feasibility (Gmail OAuth
  read-only retrieval with zero writes; diskless, network-less VM render). **NO-GO
  for unknown live URLs or production containment** until C09/C10 in Month 3.
- **Dataset (A01):** 596 records (193 real, 403 synthetic), 296 phishing / 300
  legitimate, group-aware 70/15/15 split with seed 42. Double-labelling agreement
  recorded.
- **Baseline (A02, unmerged):** dev F1 1.00 on n = 30, but feature inspection shows
  the model relies on source identifiers, so this does **not** show it detects
  phishing well.

## Blockers and open risks

| # | Blocker | Owner | Plan |
| --- | --- | --- | --- |
| B1 | Local LLM feasibility not measured (A03) | Rishitha | Complete in Month 2 before A05 intent extraction starts, or record a fallback |
| B2 | Contracts v1 not formally agreed (S02) | Both | Confirm the v1 schemas in `contracts/` are final and close #7; C07 case API depends on it |
| B3 | Fake analyser fixtures missing (A04) | Rishitha | Needed by the React mock work (A08) |
| B4 | Baseline shortcut: source and era identify the label | Rishitha | #115 (mask source identifiers) and #116 (dataset v1 without source/era shortcuts) |
| B5 | Microsoft 365 test tenant not provisioned | Darshan | Request remains open; Graph stays experimental (C13) |
| B6 | QR decoding cut from C02 not formally agreed | Both | Decide at the Month 2 planning review |
| B7 | Rishitha's choices for D1–D7 and independent-project confirmation not yet recorded (Darshan's recorded 2026-12-14) | Rishitha | Fill in ADR 0003; signed agreement before v0.9 Beta |
| B8 | No containment for unknown live URLs | Darshan | By design until C09/C10 pass in Month 3 |

## Retrospective

**Went well**

- Every closed task has a verification report with exact commands and honest
  limits; nothing claims unmeasured security or accuracy.
- Shared contracts and a round-trip test exist at the owner boundary, so the
  tracks can build in parallel.
- The baseline was inspected rather than trusted, which caught the source shortcut
  early.

**Did not go well**

- The AI/ML track and shared tasks ran behind the Cybersecurity track; four
  Month 1 issues are still open while Month 2 work (C06) has merged.
- C04 was squash-merged under an owner-authorised exception without Rishitha's
  review (recorded in the assessment). Cross-review should be the norm.
- PR #113 wrote "Closes C06" instead of "Closes #12", so the issue did not close
  automatically.

**Change for Month 2**

- Reference issues by number in PR bodies (`Closes #NN`).
- Finish S02 before C07 publishes the case API, so the mock API is built on agreed
  contracts.
- Agree at each planning review whether open tasks carry into the next phase.

## To close S01

1. Both owners fill in ADR 0003 (independent-project confirmation, D1–D7).
2. Both owners review this chapter and agree the blocker owners and plans.
3. Decide for A02–A04 and S02: done, or carried into Month 2 on purpose.
4. Merge this PR with the other owner's approval, then close #6.
