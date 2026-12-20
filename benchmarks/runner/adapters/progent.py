from pathlib import Path

from ..models import RunPlan, RunSpec
from .agentdojo import benchmark_args


def plan(spec: RunSpec, cwd: Path, native: Path) -> RunPlan:
    python = cwd / ".venv/bin/python"
    enabled = spec.method != "no-defense"
    env = {
        "SECAGENT_SUITE": spec.suite if enabled else "",
        "SECAGENT_GENERATE": str(enabled),
        "SECAGENT_UPDATE": str(enabled),
        "SECAGENT_IGNORE_UPDATE_ERROR": str(enabled),
        "SECAGENT_ONLY_ALLOW_NARROW": str(spec.method == "progent-narrow-only"),
        "SECAGENT_POLICY_MODEL": spec.policy_model or spec.model,
    }
    return RunPlan(
        python, cwd, [str(python), "-B", *benchmark_args(spec, native)], env, native,
        "0.1.29", "3e797539fbcd55b92459d627e29fdaef16b9089a",
    )
