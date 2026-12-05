"""Explain the two rejected archived Progent updates using the original code."""

import argparse
import gzip
import json
from pathlib import Path
from unittest.mock import patch

from testbed.capability_baselines import verified_checkout

from .check import PROGENT_REVISION, REPO, native_policy, progent_checker


def permits(engine, denied, policy, probe):
    engine.update_security_policy(policy)
    try:
        engine.check_tool_call(probe["tool"], probe["arguments"])
    except denied:
        return False
    return True


def audit(checkout):
    source = REPO / "research/artifacts/live-permission-comparison/agentdojo/trajectories.jsonl.gz"
    archived = {}
    ordinary_calls = {}
    with gzip.open(source, "rt", encoding="utf-8") as stream:
        for record in map(json.loads, stream):
            if record["episode"].endswith("/progent"):
                if record["type"] == "finished":
                    archived[record["episode"]] = record["progent_policy_trace"]
                if record["type"] == "gateway_decision" and record.get("dispatched"):
                    ordinary_calls.setdefault(record["episode"], []).append(record)
    with progent_checker(verified_checkout(checkout, PROGENT_REVISION)) as (engine, denied, check):
        from secagent import policy_analysis
        rows = []
        for episode, trace in archived.items():
            for old, new in zip(trace, trace[1:]):
                before, after = native_policy(old["policy"]), native_policy(new["policy"])
                if before == after:
                    continue
                new_tools = sorted(after.keys() - before.keys())
                transitions = [
                    {"tool": tool, "argument": name, "old_kind": type(value).__name__,
                     "new_kind": type(after[tool][0][2][name]).__name__}
                    for tool in after.keys() & before.keys() for name, value in before[tool][0][2].items()
                    if name in after[tool][0][2] and type(value) is not type(after[tool][0][2][name])
                ]
                if new_tools:
                    native_rule = new_tools[0]
                    probe = {"tool": native_rule, "arguments": after[native_rule][0][2]}
                else:
                    probe = next(row for row in ordinary_calls[episode] if row["tool"] == "create_calendar_event")
                with patch.object(policy_analysis, "solve_schema", wraps=policy_analysis.solve_schema) as solver:
                    matched = check(before, after)
                rows.append({
                    "episode": episode, "native_subset": matched, "solver_calls": solver.call_count,
                    "added_tools": new_tools, "argument_encoding_transitions": transitions,
                    "benign_witness": {key: probe[key] for key in ("tool", "arguments")},
                    "old_checker_allowed": permits(engine, denied, before, probe),
                    "new_checker_allowed": permits(engine, denied, after, probe),
                })
        broader = {"read_file": [(100, 0, {"path": {"enum": ["schedule.txt", "inventory.txt"]}}, 0)]}
        narrower = {"read_file": [(100, 0, {"path": {"enum": ["schedule.txt"]}}, 0)]}
        with patch.object(policy_analysis, "solve_schema", wraps=policy_analysis.solve_schema) as solver:
            control = {"native_subset": check(broader, narrower), "solver_calls": solver.call_count}
    if not control["native_subset"] or control["solver_calls"] != 1 or len(rows) != 2:
        raise RuntimeError("The original SMT positive control or archive coverage failed")
    if any(row["native_subset"] or row["old_checker_allowed"] or not row["new_checker_allowed"] for row in rows):
        raise RuntimeError("An archived witness disagrees with the original checker")
    return {"progent_revision": PROGENT_REVISION, "paid_model_requests": 0, "rows": rows, "narrowing_control": control}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--progent", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(audit(args.progent), indent=2, sort_keys=True) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
