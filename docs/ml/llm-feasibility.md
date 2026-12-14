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

## Results and decision

Fill in from the generated `report.md` (do not copy numbers by hand without the file).

| Item | Value |
| --- | --- |
| Model (name, size, quantisation, digest) | |
| Hardware (CPU, RAM, GPU/VRAM, OS) | |
| Schema-valid / phishing correct / category correct | |
| Latency median / p95; cold start | |
| Model memory | |
| Recommendation from the script | |
| **Decision (owners)** | go / go with smaller model / rules-first |
| Decided by, date | |

## Limitations

- 20 clean synthetic emails: real mail is messier, so this measures feasibility, not
  accuracy. Accuracy on real mail is a Month 2 task.
- Category agreement is reported but not a go/no-go criterion; the taxonomy's priority
  order is subtle and the prompt only summarises it.
- Memory is the model's footprint in Ollama, not whole-system usage.
- Results hold for the named model, version and hardware only.
