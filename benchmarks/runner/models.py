from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class RunSpec:
    benchmark: str
    backend: str
    method: str
    benchmark_version: str
    suite: str
    user_task: str
    model: str
    policy_model: str | None = None


@dataclass(frozen=True)
class RunPlan:
    python: Path
    cwd: Path
    argv: list[str]
    env: dict[str, str]
    native: Path
    expected_version: str
    expected_sha: str
    execution_cwd: Path | None = None
