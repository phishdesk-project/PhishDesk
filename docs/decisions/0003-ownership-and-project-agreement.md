# 0003 – Ownership and project agreement

**Status:** Proposed. Both owners must review and record a choice for every item below.
**Date:** 2026-12-14
**Proposed by:** Darshan (Cybersecurity/backend)
**Reviewer:** Rishitha (AI/ML)
**Related issue:** S01 #6

## Context

S01 asks both owners to review IP ownership, the licence and DCO choice,
authorship, account custody, a leave scenario and commercial decisions before the
Month 1 gate. [governance.md](../governance.md) lists these items as a draft
checklist and says a written agreement is needed before public launch.

This record turns that checklist into decisions. For each item it gives the
options, a recommended default and the reason. **Nothing here is agreed until
both owners write their choice in the Decision column.** No agreement is signed
by automation, and this file is not a legal contract.

## Precondition: independent project

PhishDesk is the owners' own independent project. It is not coursework and is
not built for a college or university. Each owner confirms this so that no
institution or employer can claim rights in it later.

| Owner | Not coursework or a college/university assignment | No college, university or employer funding, equipment or paid time used | Date |
| --- | --- | --- | --- |
| Darshan | Confirmed | Confirmed: no college, university or employer resources used | 2026-12-14 |
| Rishitha | Confirmed | Confirmed: no college, university or employer resources used | 2026-12-14 |

If either answer changes, for example the project is submitted for credit or
built on an employer's time, revisit D1, D4 and D6 before relying on them.

## Decisions

| # | Item | Options | Recommended default | Decision (both initial) |
| --- | --- | --- | --- | --- |
| D1 | Licence | Keep Apache-2.0 · change before launch | **Keep Apache-2.0.** It is already in `LICENSE`, includes a patent grant and is common for security tooling. Changing later needs every contributor's consent. | Darshan: agree with default (2026-12-14) · Rishitha: agree with default (2026-12-14)| 
| D2 | Contributor terms | DCO (`Signed-off-by`) · CLA · none | **DCO, enforced from the first outside contribution.** No paperwork for contributors; certifies they may submit the code. A CLA is only needed if a future relicence or dual licence is planned. | Darshan: agree with default (2026-12-14) · Rishitha: agree with default (2026-12-14)|
| D3 | Report and paper authorship | Alphabetical · by track lead · by contribution | **By track lead per chapter, both named on joint chapters.** Each chapter names its lead and reviewer; joint papers list both owners and order by contribution, agreed before drafting. | Darshan: agree with default (2026-12-14) · Rishitha: agree with default (2026-12-14)|
| D4 | Account, domain and package custody | One holder · both owners | **Both owners hold owner rights** on the GitHub organisation and any domain, PyPI/npm package or container registry. 2FA on, recovery codes stored separately by each owner, no shared passwords. | Darshan: agree with default (2026-12-14) · Rishitha: agree with default (2026-12-14)|
| D5 | One owner leaves | Keeps owner access · hands over access · stays as advisor | **Hand over access, keep attribution.** Published work stays under Apache-2.0 either way; it cannot be withdrawn. The leaving owner keeps attribution, hands over account and package access within an agreed time, and the remaining owner may continue the project. | Darshan: agree with default (2026-12-14) · Rishitha: agree with default (2026-12-14)|
| D6 | Commercial offers | Either may accept · both must agree | **Both must agree in writing** before accepting funding, a sale, paid support or a commercial licence. Any revenue split is decided before acceptance, not after. | Darshan: agree with default (2026-12-14) · Rishitha: agree with default (2026-12-14)|
| D7 | Deadlock | As in governance.md | **Keep the existing rule:** write options and a measurable criterion, run a spike of at most one relative working week, then ask an agreed neutral mentor. | Darshan: agree with default (2026-12-14) · Rishitha: agree with default (2026-12-14)|

## Timing

- **Month 1 gate (S01):** both owners have confirmed the independent-project
  precondition and filled in the Decision column. Items still undecided are
  listed in the chapter 1 retrospective with an owner and a target phase.
- **Before v0.9 Beta (S13):** the written agreement covering D1–D6 is signed by
  both owners outside the repository. The repository records only that it exists
  and its date, never its private terms.

## Consequences

- If D2 chooses DCO, `CONTRIBUTING.md` must say so and a DCO check is added to CI
  before the first outside contribution. Neither owner adds `Signed-off-by` on
  behalf of somebody else.
- If D4 is accepted, organisation ownership is changed by the owners themselves in
  GitHub settings. No membership, credential or security setting is changed by
  this record.
- If the project stops being independent (coursework, or college, university or
  employer resources), this record is revised before any public launch.
