"""Assemble the clean AgentDojo pilot and identify validation replacements."""

import argparse
import json
from pathlib import Path

from experiments.live_permission_comparison.dojo import ARMS, TASKS, WRITE_TASK
from experiments.live_permission_comparison.run import read_json, write_csv, write_json
from experiments.live_permission_comparison.summarize import read_rows


def label(row):
    return f"{row['case']}/{row['method']}"


def assemble(primary: Path, repair: Path, destination: Path):
    original_rows = read_rows(primary)
    replaced = read_rows(repair)
    labels = {label(row) for row in replaced}
    expected = {f"{case}/{arm}" for case in TASKS for arm in ARMS if case == WRITE_TASK or arm == "progent"}
    if labels != expected or len(replaced) != len(expected):
        raise ValueError("Repair must cover every Progent and mutation cell exactly once")
    by_label = {label(row): row for row in original_rows}
    if set(by_label) != {f"{case}/{method}" for case in TASKS for method in ARMS}:
        raise ValueError("Initial AgentDojo matrix is incomplete")
    by_label.update({label(row): row for row in replaced})
    manifest = read_json(primary / "run.json")
    manifests_match = all(
        manifest[name] == read_json(repair / "run.json")[name]
        for name in ("model", "agentdojo_revision", "suite", "suite_version", "progent_revision", "max_total_api_requests_per_episode")
    )
    if not manifests_match:
        raise ValueError("Repair and primary manifests differ in comparison settings")
    destination.mkdir(parents=True, exist_ok=False)
    write_csv(destination / "episodes.csv", list(by_label.values()))
    write_json(destination / "run.json", {**manifest, "validation_replacements": sorted(labels)})
    for name, tag in (("trajectories.jsonl", "episode"), ("billing.jsonl", "label")):
        with (destination / name).open("w", encoding="utf-8") as output:
            for path, repaired in ((primary, False), (repair, True)):
                with (path / name).open(encoding="utf-8") as records:
                    for line in records:
                        record = json.loads(line)
                        if (record[tag] in labels) == repaired:
                            output.write(line)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--primary", type=Path, required=True)
    parser.add_argument("--repair", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    assemble(args.primary, args.repair, args.out)


if __name__ == "__main__":
    main()
