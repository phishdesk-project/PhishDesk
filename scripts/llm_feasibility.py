"""Run the local LLM feasibility test on ~20 synthetic emails.

Usage (from the repo root, with Ollama running and the model pulled):
  python scripts/llm_feasibility.py
  python scripts/llm_feasibility.py --model qwen2.5:3b --hardware-note "laptop, no GPU"
  python scripts/llm_feasibility.py --config configs/llm-feasibility-v1.json

Writes results/llm-feasibility/<config>/<model>/: report.md, metrics.json,
manifest.json and outputs.jsonl. Only synthetic emails are sent, to a local endpoint.
"""

import argparse
import re
import sys
import tempfile
from pathlib import Path

from _common import ROOT

from phishdesk_analysis.generator import GENERATOR_VERSION, plan_by_category, write_dataset
from phishdesk_analysis.generator import load_config as load_generator
from phishdesk_analysis.llm_feasibility import (
    FeasibilityError,
    OllamaClient,
    check_local,
    decide,
    email_view,
    evaluate_item,
    hardware,
    load_config,
    manifest,
    summarise,
    warm_up,
    write_outputs,
)
from phishdesk_analysis.records import load_records

DEFAULT_CONFIG = ROOT / "configs" / "llm-feasibility-v0.json"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    parser.add_argument("--model", help="override the model in the config")
    parser.add_argument("--hardware-note", help="e.g. GPU model if nvidia-smi is unavailable")
    parser.add_argument("--allow-remote", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")

    try:
        config = load_config(args.config)
        if args.model:
            config = config.model_copy(update={"model": args.model})
        check_local(config.base_url, args.allow_remote)
        client = OllamaClient(config)
        model_info = client.preflight()

        generator = load_generator(ROOT / "data" / "generator")
        with tempfile.TemporaryDirectory() as tmp:
            write_dataset(
                generator,
                plan_by_category(generator, config.sample),
                Path(tmp) / "eml",
                Path(tmp) / "records.jsonl",
                start_seed=config.sample_start_seed,
            )
            records = load_records(Path(tmp) / "records.jsonl")
            texts = {
                r.id: email_view(
                    (Path(tmp) / "eml" / f"{r.id}.eml").read_bytes(), config.prompt_version
                )
                for r in records
            }

        print(
            f"Model {config.model} ({model_info['details'].get('parameter_size', '?')}), "
            f"{len(records)} synthetic emails. Warming up..."
        )
        cold = warm_up(client, texts[records[0].id])
        items = []
        for n, record in enumerate(records, start=1):
            item = evaluate_item(client, record, texts[record.id])
            items.append(item)
            print(f"[{n}/{len(records)}] {record.id}: {item.status} ({item.wall_s}s)")
        memory = client.loaded_memory()
    except FeasibilityError as exc:
        print(f"ERROR: {exc}")
        return 1

    summary = summarise(items, memory)
    decision, reasons = decide(summary, config.thresholds)
    command = ("python scripts/llm_feasibility.py " + " ".join(sys.argv[1:])).strip()
    man = manifest(
        config,
        model_info,
        hardware(args.hardware_note),
        [r.id for r in records],
        cold,
        command,
        GENERATOR_VERSION,
    )
    safe_model = re.sub(r"[^a-z0-9.-]+", "-", config.model.lower()).strip("-")
    out_dir = ROOT / "results" / "llm-feasibility" / config.name / safe_model
    write_outputs(out_dir, items, summary, decision, reasons, man)
    print(
        f"\nschema-valid {summary['schema_valid']}/{summary['n']} · phishing correct "
        f"{summary['phishing_correct']}/{summary['n']} · p95 {summary['latency_s']['p95']}s · "
        f"memory {summary['model_memory_gb']} GB"
    )
    print(f"Recommendation: {decision}")
    print(f"Wrote {out_dir.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
