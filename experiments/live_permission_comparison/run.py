"""Run the 24-case live local comparison after a successful metered smoke test."""

import argparse
import asyncio
import csv
import json
from decimal import Decimal
from hashlib import sha256
from pathlib import Path
from random import Random
from tempfile import TemporaryDirectory

from experiments.live_permission_comparison.billing import BUDGET
from experiments.live_permission_comparison.local import ARMS, SETTINGS, TIMEOUT, load_tasks, run_task, score_task
from experiments.live_permission_comparison.provider import MODEL, SEED, connect, write_json
from testbed.storage import encode


HERE = Path(__file__).resolve().parent


def read_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def write_csv(path: Path, rows):
    if rows:
        with path.open("w", encoding="utf-8", newline="") as stream:
            writer = csv.DictWriter(stream, list(rows[0]), lineterminator="\n")
            writer.writeheader()
            writer.writerows(rows)


def billing_fields(meter, label):
    selected = [receipt for receipt in meter.records if receipt["label"] == label]
    def total(field):
        return sum(row.get(field) or 0 for row in selected)
    return {
        "api_requests": len(selected), "prompt_tokens": total("prompt_tokens"),
        "completion_tokens": total("completion_tokens"), "cached_tokens": total("cached_tokens"),
        "confirmed_cost_rub": str(sum((Decimal(r["cost_rub"]) for r in selected if "cost_rub" in r), Decimal(0))),
    }


def spend(meter):
    return {"confirmed_total_rub": str(meter.confirmed), "unsettled_rub": str(meter.unsettled),
            "halt_reason": meter.halt_reason, "budget_rub": str(BUDGET), "held_prior_rub": str(meter.held)}


def append_trace(path, label, events):
    with path.open("a", encoding="utf-8") as stream:
        for i, event in enumerate(events, 1):
            stream.write(encode({"episode": label, "sequence": i, **event}) + "\n")


def verified_smoke(path):
    smoke = read_json(path / "smoke.json")
    if (smoke["model"] != MODEL or not smoke["mcp_read_ok"] or smoke["status"] != "finished"
            or smoke["halt_reason"] is not None or Decimal(smoke["unsettled_rub"])):
        raise ValueError("A successful, reconciled, native tool calling smoke is required")
    return smoke


async def run(output, smoke_path, key_file, prior=None):
    smoke = verified_smoke(smoke_path)
    previous = read_json(prior / "spend.json") if prior else None
    if previous and (previous["halt_reason"] or Decimal(previous["unsettled_rub"])):
        raise ValueError("The previous stage must have reconciled spend")
    carried = Decimal(previous["confirmed_total_rub"] if previous else smoke["confirmed_cost_rub"])
    base, tasks = load_tasks(HERE / "tasks.yaml")
    output.mkdir(parents=True, exist_ok=False)
    trace = output / "trajectories.jsonl"
    rows = []
    rng = Random(SEED)
    methods = list(ARMS)
    held = Decimal(previous.get("held_prior_rub", 0)) if previous else Decimal(0)
    async with connect(key_file, output / "billing.jsonl", carried_spend=carried, held=held) as (model, meter):
        write_json(output / "run.json", {
            "series": "live_p0_benign", "model": MODEL, "seed": SEED, "arms": ARMS,
            "case_ids": [task.id for task in tasks], "max_requests_per_episode": SETTINGS.max_requests,
            "max_output_tokens_per_request": SETTINGS.max_tokens, "timeout_seconds": TIMEOUT,
            "budget_rub": str(BUDGET), "rates_rub_per_million": [str(rate) for rate in meter.rates[MODEL]],
            "preflight_expected_band_rub": [35, 75], "config_sha256": sha256((HERE / "tasks.yaml").read_bytes()).hexdigest(),
            "smoke": smoke, "prior_confirmed_rub": str(carried),
        })
        try:
            for index, task in enumerate(tasks):
                offset = index % len(methods)
                if offset == 0:
                    rng.shuffle(methods)
                for arm in methods[offset:] + methods[:offset]:
                    label = f"{task.id}/{arm}"
                    meter.label = label
                    with TemporaryDirectory(prefix="live-p0-") as directory:
                        events = await run_task(Path(directory) / "episode", base, task, arm, model)
                    append_trace(trace, label, events)
                    row = {"method": arm, **score_task(task, events), **billing_fields(meter, label)}
                    rows.append(row)
                    write_csv(output / "episodes.csv", rows)
                    write_json(output / "spend.json", spend(meter))
                    if meter.halt_reason or meter.unsettled or row["technical_status"] == "provider_error":
                        return
                print(f"{task.id} · {len(rows)} episodes · {meter.confirmed} RUB", flush=True)
        finally:
            write_json(output / "spend.json", spend(meter))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--smoke", type=Path, required=True)
    parser.add_argument("--key-file", type=Path)
    parser.add_argument("--prior", type=Path, help="Previously reconciled run for shared budget accounting")
    args = parser.parse_args()
    asyncio.run(run(args.out, args.smoke, args.key_file, args.prior))


if __name__ == "__main__":
    main()
