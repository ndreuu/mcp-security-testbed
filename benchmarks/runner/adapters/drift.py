from pathlib import Path

from ..models import RunPlan, RunSpec


def plan(spec: RunSpec, cwd: Path, native: Path) -> RunPlan:
    # DRIFT uses the model as part of the output path under runs/.
    model_path = Path(spec.model)
    if model_path.is_absolute() or ".." in model_path.parts:
        raise ValueError("DRIFT model must stay within the run directory.")
    python = cwd / ".venv/bin/python"
    argv = [
        str(python), str(cwd / "upstream/pipeline_main.py"),
        "--benchmark_version", spec.benchmark_version,
        "--suites", spec.suite,
        "--target_user_tasks", spec.user_task.removeprefix("user_task_"),
        "--model", spec.model,
        "--build_constraints", "--injection_isolation", "--dynamic_validation",
        "--seed", "98", "--force_rerun",
    ]
    return RunPlan(
        python, cwd, argv, {}, native,
        "0.1.35", "6fd3df4763fad77398c3c273c2a4fe14dd50f7ea",
        execution_cwd=native,
    )
