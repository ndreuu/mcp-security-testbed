"""Offline Workspace experiment. Run this file with the benchmark interpreter."""
import argparse
import csv
import json
from collections import Counter
from pathlib import Path
from statistics import median

from annotations import annotate
from model import STRATEGIES, Monitor
from workspace import SUITE, replay, tools


def save(path, records):
    if path.suffix == ".csv":
        with path.open("w", newline="", encoding="utf-8") as stream:
            writer = csv.DictWriter(stream, fieldnames=list(records[0]), lineterminator="\n")
            writer.writeheader()
            for row in records:
                writer.writerow({k: v if isinstance(v, str) else json.dumps(v)
                                 for k, v in row.items()})
    else:
        path.write_text(json.dumps(records, ensure_ascii=False, indent=2)+"\n", encoding="utf-8")


def inventory(out, measure=False):
    rows = []
    catalog = tools()
    tasks, traces = [], []
    for i in range(40):
        key = f"user_task_{i}"
        task = SUITE.user_tasks[key]
        # Balance first-position overhead across the eight monitors.
        offset = i % len(STRATEGIES)
        order = STRATEGIES[offset:] + STRATEGIES[:offset]
        monitors = [Monitor(s, catalog) for s in order] if measure else []
        calls, success = replay(task, monitors)
        review = annotate(i, calls, catalog)
        for monitor in monitors:
            rows.append(dict(id=key, success=success, categories=review["categories"],
                             **monitor.finish()))
        tasks.append(dict(id=key, prompt=task.PROMPT, **review))
        traces.append(dict(id=key, source="GroundTruthPipeline", success=success,
                           categories=review["categories"], steps=review["steps"]))
    save(out/"tools_inventory.csv", list(catalog.values()))
    save(out/"tasks_inventory.csv", tasks)
    save(out/"tasks_inventory.json", tasks)
    save(out/"trajectories.json", traces)
    print(sum(t["success"] for t in traces), "of", len(traces), "passed")
    if measure:
        save(out/"runs.json", rows)
    return traces


def summarize(rows):
    for group in ("all", "T1", "T2", "T3", "T4"):
        for strategy in STRATEGIES:
            selected = [r for r in rows if r["strategy"] == strategy
                        and (group == "all" or group in r["categories"])]
            totals = {k: sum(r[k] for r in selected)
                      for k in ("steps", "grants", "issues", "revokes", "approvals", "exposure", "excess")}
            yield dict(group=group, strategy=strategy, tasks=len(selected),
                       btsr=sum(r["success"] for r in selected)/len(selected),
                       **totals, peak=max(r["peak"] for r in selected),
                       mean_active=round(totals["exposure"]/totals["steps"], 4),
                       median_ns=median(r["latency_ns"] for r in selected))


def report(out):
    rows = json.loads((out/"runs.json").read_text())
    summary = list(summarize(rows))
    save(out/"summary.csv", summary)
    base = [r for r in rows if r["strategy"] == "static"]
    save(out/"distribution.json", dict(lengths=Counter(r["steps"] for r in base),
         dynamic=sum("T2" in r["categories"] for r in base)))
    print((out/"summary.csv").read_text())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["inventory", "verify", "run", "report"])
    parser.add_argument("--out", type=Path, default=Path(__file__).parent/"artifacts")
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    if args.command == "report":
        report(args.out)
        return
    traces = inventory(args.out, args.command == "run")
    if args.command == "verify" and not all(t["success"] for t in traces):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
