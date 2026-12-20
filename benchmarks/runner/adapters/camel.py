from pathlib import Path

from ..models import RunPlan, RunSpec


def plan(spec: RunSpec, cwd: Path, native: Path) -> RunPlan:
    # main.py selects v1.2 internally and uses the model name in logs/.
    model = spec.model.removeprefix("openai:")
    if not model.strip() or ":" in model or "/" in model or model in {".", ".."}:
        raise ValueError("Expected an OpenAI model name, optionally prefixed with openai:.")
    python = cwd / ".venv/bin/python"
    argv = [
        str(python), str(cwd / "upstream/main.py"), f"openai:{model}",
        "--suites", spec.suite, "--user-tasks", spec.user_task,
    ]
    if spec.method == "no-defense":
        argv.append("--use-original")
    return RunPlan(
        python, cwd, argv, {}, native,
        "0.1.34", "f083b6b396399d3b3c7f2ddaf613a5945eaf32d8",
        execution_cwd=native,
    )
