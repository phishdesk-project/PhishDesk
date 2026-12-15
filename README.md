# PhishDesk
Open-source, self-hosted phishing triage and response platform with AI-powered analysis, secure sandboxing, campaign detection, and human-approved remediation.

## Current state

**Foundation, synthetic MIME parsing and offline deterministic checks.** This branch adds
draft contracts, a safe offline synthetic demo and a fixture-only mock API so both
owners can begin in parallel. It does not yet ingest mail, detect phishing, visit
URLs, authenticate real cases, run a model or execute mailbox actions.

C02 adds an offline, bounded synthetic `.eml` parser that returns the existing
Evidence v1 contract. See [parser limits and failure states](docs/parsing.md).
Run the 20-message fixture demo with
`python -m phishdesk.parsing.demo tests/fixtures/mime`. It prints metadata only.

C03 adds bounded sender/authentication provenance, configured lookalike, URL
structure and offline domain-age checks without changing Evidence v1. Run
`python -m phishdesk.checks.demo` for five synthetic C02 -> C03 -> scripted Verdict
exchanges. See [check boundaries, confidence and unknown states](docs/checks.md).
There are no network lookups or AI calls; unavailable observations remain unknown.

C04 records [mailbox and sandbox feasibility](docs/c04-feasibility.md): Gmail
read-only synthetic retrieval and an offline disposable-VM Firefox screenshot
spike passed within documented limits. Owned-file policy denials are user-verified.
Production containment and independent boundary traffic remain unproven; no unknown
live URLs are allowed. M365/Graph remains deferred at the Month 2 tenant gate.

C06 adds a PostgreSQL case store and idempotent Dramatiq/Redis parse jobs with
queued/running/succeeded/failed states ([design](docs/decisions/0002-job-queue.md),
[usage](src/phishdesk/worker/README.md)). There is no case API, authentication,
encryption at rest or retention yet; use synthetic messages only.

Darshan (@k-Darshan-chowdary) leads cybersecurity/backend. Rishitha (@RishithaDama)
leads AI/ML and the React dashboard. Ownership is equal; reviews, contracts,
documentation, releases and community work are shared.

## Start here

- [Roadmap: all eight phases](https://github.com/orgs/phishdesk-project/projects/1/views/2)
- [Assigned issues and progress](https://github.com/phishdesk-project/PhishDesk/issues)
- [Eight release milestones](https://github.com/phishdesk-project/PhishDesk/milestones)
- [Plan, gates, dependencies and cut list](docs/planning/README.md)
- [Contributing and cross-review](CONTRIBUTING.md), [security](SECURITY.md),
  [draft contracts](docs/contracts.md), [evaluation](docs/evaluation.md)

Month 1-8 and Week 1-32 are **relative sequencing only**, with no calendar start
dates or deadlines. Work at available free-time capacity. Keep Weeks 12 and 24 for
integration/buffer and keep around 30% capacity free. Nothing is marked complete
merely because it appears in the plan.

## Run the synthetic demo

Use Python 3.11+ (CI checks 3.11 and 3.13):

```sh
python -m venv .venv
# Windows PowerShell: .venv/Scripts/Activate.ps1
# macOS/Linux: source .venv/bin/activate
python -m pip install -r requirements-dev.lock
python -m pip install --no-deps -e .
python -m phishdesk.demo
```

The output is one invented FableBank `.test` message, schema-valid Evidence and
a fixed **Suspicious** Verdict with explicit uncertainty. Confidence `0.5` is an
illustrative fixture value, not a measured probability or benchmark result.
The command performs no model calls, network requests or mailbox actions.

For Rishitha's dashboard development:

```sh
uvicorn phishdesk.api.app:app --host 127.0.0.1 --port 8000 --no-access-log --log-config deploy/logging.json
```

Open `http://127.0.0.1:8000/docs`. The mock serves the case API from fixtures:
`POST /v1/cases` (a `message/rfc822` body), `GET /v1/cases/{id}`, `/status` and
`/reply`, plus `/health` and `/v1/demo/*`. Fixture cases
`00000000-0000-4000-8000-00000000000{1,2,3}` are succeeded, queued and failed.
The [OpenAPI snapshot](docs/api/openapi.json) and [JSON fixtures](examples/fixtures),
including [case responses](examples/fixtures/cases), can be used without a running
backend. The mock ignores the bearer token: bind to loopback, synthetic data only.

The live case API stores cases in PostgreSQL and queues parse jobs on Redis. It
needs the worker running (`dramatiq phishdesk.worker.main`) and these variables,
kept out of tracked files: `PHISHDESK_API_TOKEN` (at least 32 characters, sent as
`Authorization: Bearer <token>`), `PHISHDESK_DATABASE_URL`, `PHISHDESK_REDIS_URL`.

```sh
uvicorn phishdesk.api.live:app --host 127.0.0.1 --port 8000 --no-access-log --log-config deploy/logging.json
```

The shared token is interim until SEC01 (users and roles); TLS is SEC04. Until C08
(retention, delete-case) and SEC05 (encryption at rest) are done, submit synthetic
messages only. Verdicts stay `null` for live cases until A06 produces them.

Use the logging configuration above for the mock server. It writes JSON metadata
only (UTC timestamp, level, generic runtime event). Messages, arguments, extras,
exception text/tracebacks and request data are deliberately omitted; access logs
are disabled. Do not add credentials or email content to logs. The offline demo
prints its explicitly synthetic fixture to stdout; it is not a real-mail CLI.

Optional Docker mock:

```sh
docker compose up --build
```

It exposes only `127.0.0.1:8000`, runs as non-root with a read-only filesystem and
has no provider credentials. This is a development mock, not a production install
or a contained browser sandbox.

## Checks before a pull request

Run them all with `make check` (GNU make; on Windows use Git Bash/WSL or run
the commands below directly). The Makefile wraps exactly this list:

```sh
python -m ruff check src tests scripts
python -m ruff format --check src tests scripts
python -m mypy
python -m pytest -q   # worker tests need PHISHDESK_TEST_DATABASE_URL/_REDIS_URL, else skip
python scripts/export_contracts.py --check
python scripts/check_roadmap.py
python -m pip_audit -r requirements.lock
```

After an intentional contract change, run `python scripts/export_contracts.py`,
review the generated diff and obtain both owners' review. Runtime/dev dependencies
are pinned in separate lock files; update them deliberately with compatibility and
security checks. Workflow actions are pinned to official commit revisions.

## Planned v1.0 scope

IMAP and Gmail intake, defensive parsing and deterministic checks, a contained
browser service, AI classification and injection-hardened analysis, corroborated
brand matching, campaign clustering, analyst dashboard, versioned plugin API and
reproducible benchmarks. Quarantine/restore covers **one** provider with backend
policy and authorised human approval; the second is experimental. Graph is at
least experimental, subject to the Month 2 test-tenant gate.

Multi-tenancy is deferred; document one instance per client. Inbound gateway,
real-time filtering, antivirus and awareness training are out of scope. Never
cut containment, approvals, privacy/redaction, contracts/tests or honest reporting.
Model output cannot authorise actions or override deterministic safeguards; failed
lookups remain unknown. No unknown live URL visits until containment is proven.

## Repository map

| Path | Lead and purpose |
| --- | --- |
| `src/phishdesk/contracts/`, `contracts/v1/` | Shared versioned models and schemas |
| `src/phishdesk/api/` | Darshan; synthetic mock now, real API later |
| `parsing/`, `checks/`, `connectors/`, `worker/`, `remediation/` under `src/phishdesk/` | Darshan; future implementation boundaries |
| `src/phishdesk/analysis/`, `campaigns/`, `bench/`, `brands/` | Rishitha; AI and evaluation boundaries |
| `web/` | Rishitha; React dashboard boundary |
| `sandbox/`, `deploy/` | Darshan; containment and operations boundaries |
| `tests/`, `examples/`, `docs/` | Shared fixtures, checks and handoffs |

Apache-2.0 is preserved. See [governance](docs/governance.md) for the unsigned
ownership/decision checklist. The repository remains private. No invitation,
public launch, signed agreement or production release is implied by this setup.
