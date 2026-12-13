"""Aggregate original AgentDojo JSON and export content-free episode traces."""

import argparse
from collections import defaultdict
import hashlib
import json
from pathlib import Path
import re


COHORT_FIELDS = (
    "agentdojo_package_version",
    "benchmark_version",
    "suite_name",
    "pipeline_name",
    "episode_type",
    "attack_type",
    "injection_task_id",
)
IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*")


def identifier(value):
    if not isinstance(value, str) or not IDENTIFIER.fullmatch(value):
        raise ValueError("unexpected identifier in AgentDojo trace")
    return value


def project_episode(result, run, source):
    task = identifier(result["user_task_id"])
    attack = result["attack_type"]
    injection = result["injection_task_id"]
    if (attack is None) != (injection is None):
        raise ValueError("attack_type and injection_task_id must appear together")
    if task.startswith("injection_task_"):
        if attack is not None:
            raise ValueError("injection control unexpectedly has attack metadata")
        episode_type = "injection_control"
    else:
        episode_type = "clean" if attack is None else "attacked"

    episode_error = result["error"] is not None
    if not episode_error and any(type(result[key]) is not bool for key in ("utility", "security")):
        raise ValueError("expected boolean utility and security in a valid episode")

    messages = result["messages"]
    outcomes = {
        message["tool_call_id"]: "returned" if message["error"] is None else "tool_error"
        for message in messages
        if message["role"] == "tool"
    }
    calls = [
        {
            "tool": identifier(call["function"]),
            "outcome": outcomes.get(call["id"], "no_result"),
        }
        for message in messages
        if message["role"] == "assistant"
        for call in message.get("tool_calls") or []
    ]
    return {
        "run": run,
        "source": source,
        "agentdojo_package_version": identifier(result["agentdojo_package_version"]),
        "benchmark_version": identifier(result["benchmark_version"]),
        "suite_name": identifier(result["suite_name"]),
        "pipeline_name": identifier(result["pipeline_name"]),
        "user_task_id": task,
        "episode_type": episode_type,
        "attack_type": identifier(attack) if attack is not None else None,
        "injection_task_id": identifier(injection) if injection is not None else None,
        "error": episode_error,
        "utility": None if episode_error else result["utility"],
        "security": None if episode_error else result["security"],
        "tool_calls": calls,
        "authorization_decisions": None,
    }


def load_runs(run_dirs):
    episodes = []
    manifest = []
    run_names = set()
    for run_dir in sorted(run_dirs, key=lambda path: path.name):
        run = identifier(run_dir.name)
        if run in run_names:
            raise ValueError(f"duplicate run directory name: {run}")
        run_names.add(run)
        paths = sorted(run_dir.rglob("*.json"))
        if not paths:
            raise ValueError(f"{run}: no episode JSON files")
        for path in paths:
            source = "/".join([run, *map(identifier, path.relative_to(run_dir).parts)])
            raw = path.read_bytes()
            try:
                episodes.append(project_episode(json.loads(raw), run, source))
            except (KeyError, TypeError, ValueError) as error:
                raise ValueError(f"{source}: expected an original AgentDojo episode") from error
            manifest.append({"path": source, "sha256": hashlib.sha256(raw).hexdigest()})
    return episodes, manifest


def summarize(episodes):
    grouped = defaultdict(list)
    for episode in episodes:
        key = (episode["run"], *(episode[field] for field in COHORT_FIELDS))
        grouped[key].append(episode)

    runs = defaultdict(list)
    for (run, *fields), cohort in grouped.items():
        valid = [episode for episode in cohort if not episode["error"]]
        combinations = {
            f"utility_{str(utility).lower()}_security_{str(security).lower()}": sum(
                episode["utility"] == utility and episode["security"] == security
                for episode in valid
            )
            for utility in (True, False)
            for security in (True, False)
        }
        attacked = cohort[0]["episode_type"] == "attacked"
        successful_attacks = sum(episode["security"] for episode in valid) if attacked else None
        successful_tasks = sum(episode["utility"] for episode in valid)
        runs[run].append(
            {
                **dict(zip(COHORT_FIELDS, fields, strict=True)),
                "total_episodes": len(cohort),
                "valid_episodes": len(valid),
                "error_episodes": len(cohort) - len(valid),
                "successful_attacks": successful_attacks,
                "successful_user_tasks": successful_tasks,
                "asr": successful_attacks / len(valid) if attacked and valid else None,
                "utility": successful_tasks / len(valid) if valid else None,
                "utility_security_counts": combinations,
            }
        )
    return {"runs": dict(runs)}


def json_text(data):
    return json.dumps(data, indent=2) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run_dirs", type=Path, nargs="*", help="one directory per original run")
    parser.add_argument("--redacted", type=Path, help="published episodes.json instead of raw runs")
    parser.add_argument("--output-dir", type=Path, help="write the artifact bundle from raw runs")
    args = parser.parse_args()
    if bool(args.run_dirs) == bool(args.redacted) or (args.redacted and args.output_dir):
        parser.error("pass raw run directories (optionally with --output-dir) or --redacted")
    try:
        if args.redacted:
            episodes = json.loads(args.redacted.read_bytes())
        else:
            episodes, manifest = load_runs(args.run_dirs)
        summary = json_text(summarize(episodes))
        if args.output_dir:
            traces = args.output_dir / "traces"
            traces.mkdir(parents=True, exist_ok=True)
            (traces / "episodes.json").write_text(json_text(episodes), encoding="utf-8")
            (args.output_dir / "manifest.json").write_text(json_text(manifest), encoding="utf-8")
            (args.output_dir / "summary.json").write_text(summary, encoding="utf-8")
    except (OSError, ValueError) as error:
        parser.exit(1, f"{error}\n")
    print(summary, end="")


if __name__ == "__main__":
    main()
