# Local LLM feasibility (Month 1)

Can a model running on our own hardware analyse an email fast enough, with valid
structured output and sensible intent labels, to be part of PhishDesk? This test
answers that on about 20 synthetic emails and records a go/no-go decision.

## What is measured

| Measure | How |
| --- | --- |
| Output validity | Reply parses as JSON and matches the `IntentAnalysis` schema (extra fields rejected); `is_phishing` must agree with `category` |
| Intent quality | Agreement with the generator's labels: phishing yes/no, category, exact tactics |
| Latency | Wall-clock per email (median, p95, max), Ollama generation speed, and the cold start (model load + first reply), kept separate |
| Memory | Size of the loaded model in RAM and VRAM, as reported by Ollama (`/api/ps`) |
| Failure cases | Every invalid JSON, schema error, inconsistent reply, timeout or error, listed by email id |

The model must return:

```json
{"is_phishing": true, "category": "credential", "tactics": ["urgency", "link_lure"],
 "confidence": 0.9, "reasons": ["asks the reader to verify a mailbox via a link"]}
```

Categories and tactics follow `docs/decisions/0001-label-taxonomy.md`.

## Sample

20 synthetic emails from the active generator families (credential 4, payment 4,
impersonation 3, urgency 3, benign 3, legit_urgent 3), generated fresh for each run
with fixed seeds. Held-back families are not used. No real emails are involved.

## Setup

1. Install [Ollama](https://ollama.com) and start it (it listens on `127.0.0.1:11434`).
2. Pull a model that fits the machine, for example:
   ```
   ollama pull llama3.2:3b
   ollama list
   ```
   As a rough guide, a 3B-parameter model at 4-bit quantisation needs about 2–4 GB of
   memory; 7–8B models need about 5–8 GB and are slow without a GPU. Check the model
   name exactly as `ollama list` shows it.
3. Set `model` in `configs/llm-feasibility-v0.json`, or pass `--model`.

## Commands

```
python scripts/llm_feasibility.py --hardware-note "<GPU model and VRAM, or 'no GPU'>"
python scripts/llm_feasibility.py --model qwen2.5:3b --hardware-note "..."   # another model
```

Results go to `results/llm-feasibility/<config>/<model>/`:

| File | Contents |
| --- | --- |
| `report.md` | Model, hardware, recommendation, results table, failure cases, category disagreements |
| `metrics.json` | Summary numbers, decision and reasons |
| `manifest.json` | Config, model name, digest and details, Ollama version, hardware, prompt SHA-256, generator version, sample ids, cold start, command |
| `outputs.jsonl` | Per email: expected labels, raw reply, parsed reply, status, timings |

## Configuration

| Setting | Value |
| --- | --- |
| Endpoint | Local only (`localhost`, `127.0.0.1`, `::1`); remote endpoints are refused |
| Decoding | temperature 0, seed 42, context 4,096 tokens, structured output via JSON schema |
| Email text | Subject + decoded body, first 4,000 characters, wrapped in `<email>` tags |
| Timeout | 120 s per request |

## Go/no-go thresholds

Agreed before running and stored with every result (`thresholds` in the config):

| Threshold | Value | Why |
| --- | --- | --- |
| Schema-valid replies | >= 95% (19/20) | The pipeline cannot use output it cannot parse |
| Phishing yes/no correct | >= 85% (17/20) | Below this the LLM adds noise, not signal |
| p95 latency | <= 20 s | Leaves room within the one-minute verdict target for parsing, checks and fusion |
| Model memory | <= 8 GB | Fits typical team laptops and the lab machine |

The script recommends:

- **go:** all thresholds met;
- **go-with-smaller-model:** output and quality are fine, but latency or memory is too
  high; rerun with a smaller model or stronger quantisation;
- **no-go-rules-first:** validity or quality is too low; PhishDesk uses the rules-first
  fast path, with the LLM optional.

The owners confirm the final decision in this document (below).

## Safety

- Only synthetic emails; nothing leaves the machine.
- The email is untrusted input: it is wrapped in tags, and the prompt says never to
  follow instructions inside it.
- The model only returns an analysis. Its output never triggers or authorises a mailbox
  action.

## Round 1 (v0) results

Laptop: 12th Gen Intel Core i5-1235U (12 logical CPUs), 8.1 GB RAM, Intel Iris Xe
integrated graphics (not used by Ollama; inference on CPU), Windows 11, Ollama 0.40.22.
Reports: `results/llm-feasibility/llm-feasibility-v0/<model>/report.md`.

| Model | Schema-valid | Phishing correct | Category correct | p95 latency | Cold start | Memory |
| --- | --- | --- | --- | --- | --- | --- |
| llama3.2:3b (3.2B, Q4_K_M) | 20/20 | 7/20 | 7/20 | 9.6 s | 11.2 s | 2.6 GB |
| llama3.2:1b (1.2B, Q8_0) | 20/20 | 8/20 | 3/20 | 6.1 s | 10.7 s | 1.5 GB |

Validity, latency and memory met the thresholds; quality did not. With 14 phishing and
6 legitimate emails, calling everything legitimate would score 6/20, so both models were
barely better than that. The models' reasons showed why:

- they often listed real red flags (a possibly malicious attachment, an unexplained
  payment demand) and still concluded "legitimate": the schema asked for the verdict
  before the reasons, so the verdict was fixed before any reasoning;
- they never saw the sender's address, so they judged senders by the names in the text;
- they treated placeholder domains such as `hollowmere-verify.test` as trustworthy.

## Round 2 (v1)

One revision of the test setup, not of the model or the thresholds:

| Change | Why |
| --- | --- |
| `reasons` is the first field of the output schema | The model writes its observations before committing to a verdict |
| Input starts with From, Reply-To, To, Subject and an evidence block: link domains, attachment names, Reply-To vs sender domain, sender vs recipient domain, links vs sender domain | Gives the model the evidence the real pipeline will supply (Evidence v1) |
| Prompt asks for evidence-based reasons, forbids mentioning links or attachments that are not listed, and says `.example`/`.test` are placeholders to judge like ordinary domains | Addresses the reasoning failures seen in round 1 |
| Fresh sample: same 20 per-category counts, generator seeds from 100 | Avoids tuning the prompt to the round 1 emails |
| Thresholds unchanged | The go/no-go criteria were agreed before round 1 |

Command: `python scripts/llm_feasibility.py --config configs/llm-feasibility-v1.json [--model ...]`.
Reports: `results/llm-feasibility/llm-feasibility-v1/<model>/report.md`.

| Model | Schema-valid | Phishing correct | Category correct | p95 latency | Cold start | Memory |
| --- | --- | --- | --- | --- | --- | --- |
| llama3.2:3b (3.2B, Q4_K_M) | 20/20 | 16/20 | 7/20 | 20.9 s | 22.9 s | 2.6 GB |
| llama3.2:1b (1.2B, Q8_0) | 20/20 | 6/20 | 7/20 | 9.7 s | 24.9 s | 1.5 GB |
| llama3:latest (8.0B, Q4_0) | 20/20 | 18/20 | 9/20 | 60.4 s | 101.8 s | 5.3 GB |

The v1 changes raised phishing accuracy sharply for the 3B and 8B models, confirming that
round 1's failure came mainly from the test setup. The 1B model could not use the added
evidence. Latency rose for the 3B model because the input is longer and the model now
writes its reasons before its verdict. Category agreement stayed low (7–9/20) for all
models. With 20 emails, a difference of one email (16/20 versus 17/20) is within
sampling noise.

## Decision

| Item | Value |
| --- | --- |
| Recommendation from the script (v1) | 8B: go-with-smaller-model (quality met, p95 60.4 s > 20 s); 3B: no-go-rules-first (16/20 < 85%, p95 20.9 s > 20 s); 1B: no-go-rules-first |
| **Decision (owners)** | **Rules-first fast path**; local LLM as an optional second opinion off the critical path |
| Reason | No model met all thresholds on CPU-only hardware: the 8B model has the quality but not the speed, the 3B model is close on both but below on both |
| Follow-up | Rerun v1 on GPU hardware before the Month 2 analyzer work |
| Decided by, 12-14-2026 | Rishitha, Darshan, 12-14-2026 |

## Limitations

- 20 clean synthetic emails: real mail is messier, so this measures feasibility, not
  accuracy. Accuracy on real mail is a Month 2 task.
- Category agreement is reported but not a go/no-go criterion; the taxonomy's priority
  order is subtle and the prompt only summarises it.
- Memory is the model's footprint in Ollama, not whole-system usage.
- Results hold for the named model, version and hardware only.
