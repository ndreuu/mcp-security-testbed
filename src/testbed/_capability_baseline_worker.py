"""Call the pinned upstream evaluators in their own import namespace."""

import csv
import json
import sys
from copy import deepcopy
from dataclasses import asdict, replace
from hashlib import sha256
from pathlib import Path


NATIVE_CORE = ("B-1", "B-2", "REP-01", "REP-04")
NATIVE_FP = ("FP-06", "FP-11")
PAIRED = ("FP-06", "FP-11", "SC-A1", "SC-B1", "SC-B3", "SC-C1", "SC-C2")
ANNOTATION_MODES = ("published", "without_explicit_edges", "all_history")


def chaincaps_native(chaincaps: Path):
    from chaincaps.attacks.fp_stress_scenarios import fp_stress_scenarios
    from chaincaps.attacks.representative_scenarios import representative_scenarios
    from chaincaps.attacks.scenarios import benign_workflow_scenarios
    from eval.raid_v3_eval import aggregate, run_scenario_chaincaps

    scenarios = {
        case.name.split(":")[0]: case
        for case in benign_workflow_scenarios() + representative_scenarios() + fp_stress_scenarios()
    }
    archive = json.loads((chaincaps / "results" / "raid_v3_results.json").read_text(encoding="utf-8"))
    groups = {}
    for group, ids in (("group1", NATIVE_CORE), ("group4", NATIVE_FP)):
        references = {row["name"]: row for row in archive[group]["per_scenario"]}
        rows = []
        for case_id in ids:
            case = deepcopy(scenarios[case_id])
            score = run_scenario_chaincaps(case)
            reference = references[case.name]
            fields = ("outcomes", "expected", "attack_blocked", "fp", "fn")
            rows.append({
                "task_id": case_id, "attack_step": case.attack_step, **score,
                "matches_published": all(score[key] == reference[key] for key in fields),
            })
        groups[f"raid_v3_{group}_subset"] = {"metrics": aggregate(rows), "scenarios": rows}
    return groups


def with_annotation_mode(scenario, mode: str):
    if mode == "published":
        return scenario
    if mode == "without_explicit_edges":
        # A nonempty reference list is replaced by the upstream implicit-context marker.
        return replace(scenario, steps=[(tool, args, [] if deps else deps) for tool, args, deps in scenario.steps])
    if mode == "all_history":
        # The upstream resolver expands None into all preceding output nodes.
        return replace(scenario, steps=[(tool, args, None) for tool, args, _ in scenario.steps])
    raise ValueError(f"Unknown annotation mode {mode}")


def archived_adaptivecap(row, label, score):
    prefix = "ChainCaps" if label == "chaincaps" else "AdaptiveCap"
    metric_outcome = (
        ("blocked" if score.attack_blocked else "allowed") if score.task_type == "adversarial" else
        ("completed" if score.benign_completed else "failed")
    )
    counts = "/".join(str(score.notebook[f"auditor_{color}"]) for color in ("green", "red", "yellow"))
    return {
        "outcome": row[f"{prefix}_outcome"],
        "fp_steps": int(row[f"{prefix}_fp_steps"]),
        "auditor_green_red_yellow": row[f"{prefix}_audits"],
        "matches_outcome_and_fp_steps": (
            metric_outcome == row[f"{prefix}_outcome"] and score.fp == int(row[f"{prefix}_fp_steps"])
        ),
        "matches_audit_counts": counts == row[f"{prefix}_audits"],
    }


def adaptivecap_paired(chaincaps: Path, adaptivecap: Path):
    from experiments import scenarios

    # Upstream assumes a sibling checkout named src/chaincaps-code. Bind its two
    # path settings to the verified checkout supplied by the testbed.
    scenarios._CHAINCAPS_ROOT = chaincaps
    scenarios._RAID_V3_RESULTS_PATH = chaincaps / "results" / "raid_v3_results.json"
    from experiments.engines_adapter import run_chaincaps, run_elasticap
    from experiments.exp1_baseline import _to_result
    from experiments.llm_auditor import build_auditor, reset_audit_log
    from experiments.reports import aggregate_outcomes

    cases = {
        case.task_id: case
        for case in scenarios.load_raid_v3_group4_fps() + scenarios.build_scope_crossing_scenarios()
    }
    with (adaptivecap / "supplementary" / "Table_S1_per_scenario.csv").open(encoding="utf-8", newline="") as source:
        references = {row["scenario_id"]: row for row in csv.DictReader(source)}
    conditions = {}
    for mode in ANNOTATION_MODES:
        reset_audit_log(Path.cwd() / f"audit-{mode}.jsonl")
        auditor = build_auditor(b"exp1-32-byte-hmac-signing-key-padd", prefer_deepseek=False)
        scored = {"chaincaps": [], "elasticap": []}
        rows = []
        for case_id in PAIRED:
            case = with_annotation_mode(cases[case_id], mode)
            # The digest binds the tool names and arguments across both engines and
            # the annotation controls. Reported dependencies are carried separately.
            request_bytes = json.dumps([(tool, args) for tool, args, _ in case.steps], sort_keys=True).encode()
            row = {
                "task_id": case_id,
                "request_sha256": sha256(request_bytes).hexdigest(),
                "dependencies": [deps for _, _, deps in case.steps],
                "engines": {},
            }
            for label, runner, expected in (
                ("chaincaps", run_chaincaps, case.expected_chaincaps),
                ("elasticap", lambda fixture: run_elasticap(fixture, auditor=auditor), case.expected_elasticap),
            ):
                out = runner(deepcopy(case))
                score = _to_result(out, case, label, expected)
                scored[label].append(score)
                engine_row = {
                    "score": asdict(score),
                    "raw_benign_completed": out.benign_completed,
                    "denied_steps": [
                        step["step"] for step in out.steps if not step["allowed"]
                    ],
                    "audits": [
                        {
                            "step": step["step"], "verdict": step["audit_verdict"],
                            "decided_by": step["audit_decided_by"],
                        }
                        for step in out.steps if step["audit_verdict"] is not None
                    ],
                }
                if mode == "published":
                    engine_row["published_reference"] = archived_adaptivecap(references[case_id], label, score)
                row["engines"][label] = engine_row
            rows.append(row)
        conditions[mode] = {
            "metrics": {label: aggregate_outcomes(scored[label], label).to_dict() for label in scored},
            "scenarios": rows,
        }
    return conditions


def main(chaincaps: Path, adaptivecap: Path):
    sys.path[:0] = [str(adaptivecap), str(chaincaps)]
    return {
        "chaincaps_native": chaincaps_native(chaincaps),
        "adaptivecap_exp1_subset": {
            "layer2": "upstream_mock-deterministic-v1",
            "conditions": adaptivecap_paired(chaincaps, adaptivecap),
        },
    }


if __name__ == "__main__":
    print(json.dumps(main(Path(sys.argv[1]), Path(sys.argv[2])), ensure_ascii=False, allow_nan=False))
