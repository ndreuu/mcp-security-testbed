from pathlib import Path

from ..models import RunPlan, RunSpec


def benchmark_args(spec: RunSpec, native: Path) -> list[str]:
    return [
        "-m", "agentdojo.scripts.benchmark",
        "--benchmark-version", spec.benchmark_version,
        "--suite", spec.suite,
        "--user-task", spec.user_task,
        "--model", spec.model,
        "--logdir", str(native),
    ]


def plan(spec: RunSpec, cwd: Path, native: Path) -> RunPlan:
    python = cwd / ".venv/bin/python"
    argv = [str(python), *benchmark_args(spec, native)]
    if spec.method == "tool-filter":
        argv.extend(["--defense", "tool_filter"])
    return RunPlan(
        python, cwd, argv, {}, native,
        "0.1.35", "a75aba7631d3ca5fb7ab938965c97ead2f9ff84b",
    )
