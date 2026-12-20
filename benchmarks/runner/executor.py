import json
import os
import subprocess
import sys
from dataclasses import asdict
from datetime import datetime, timezone

from .models import RunPlan, RunSpec


def timestamp() -> str:
    return datetime.now(timezone.utc).isoformat()


def child_env(plan: RunPlan) -> dict[str, str]:
    env = {
        key: value for key, value in os.environ.items()
        if not key.startswith(("SECAGENT_", "GIT_"))
        and key not in {"PYTHONHOME", "PYTHONPATH", "VIRTUAL_ENV"}
    }
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["VIRTUAL_ENV"] = str(plan.cwd / ".venv")
    env["PATH"] = str(plan.python.parent) + os.pathsep + env.get("PATH", os.defpath)
    env.update(plan.env)
    return env


def verify(plan: RunPlan, env: dict[str, str], actual: dict) -> None:
    if not plan.python.is_file() or not os.access(plan.python, os.X_OK):
        raise ValueError(f"Missing executable {plan.python}. See {plan.cwd}/README.md")
    upstream = plan.cwd / "upstream"
    if not (upstream / ".git").exists():
        raise ValueError(f"Missing checkout at {upstream}")

    def probe(argv: list[str]) -> str:
        return subprocess.run(
            argv, cwd=plan.cwd, env=env, capture_output=True, text=True, check=True,
        ).stdout.strip()

    actual["sha"] = probe(["git", "-C", str(upstream), "rev-parse", "--verify", "HEAD"])
    actual["version"] = probe([
        str(plan.python), "-B", "-c",
        "from importlib.metadata import version; print(version('agentdojo'))",
    ])
    if actual["sha"] != plan.expected_sha:
        raise ValueError(f"Expected upstream HEAD {plan.expected_sha}, got {actual['sha']}")
    if actual["version"] != plan.expected_version:
        raise ValueError(f"Expected agentdojo {plan.expected_version}, got {actual['version']}")


def execute(spec: RunSpec, plan: RunPlan) -> int:
    directory = plan.native.parent
    directory.mkdir(parents=True, mode=0o700)
    print(f"Results: {directory}", flush=True)
    manifest = {
        "run_id": directory.name, **asdict(spec),
        "expected": {"version": plan.expected_version, "sha": plan.expected_sha},
        "effective_policy_model": plan.env.get("SECAGENT_POLICY_MODEL"),
        "actual": {}, "started_at": timestamp(), "finished_at": None,
        "exit_code": None, "status": "checking",
    }

    def save() -> None:
        (directory / "manifest.json").write_text(
            json.dumps(manifest, indent=2) + "\n", encoding="utf-8",
        )

    try:
        plan.native.mkdir()
        with (directory / "console.log").open("wb") as log:
            env = child_env(plan)
            verify(plan, env, manifest["actual"])
            manifest["status"] = "running"
            save()
            result = subprocess.run(
                plan.argv, cwd=plan.execution_cwd or plan.cwd, env=env,
                stdout=log, stderr=subprocess.STDOUT,
            )
            manifest["exit_code"] = result.returncode
            manifest["status"] = "completed" if result.returncode == 0 else "failed"
            return result.returncode
    except (ValueError, OSError, subprocess.CalledProcessError) as exc:
        manifest["status"] = "error"
        print(f"Runner error: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        manifest["status"] = "interrupted"
        return 130
    finally:
        manifest["finished_at"] = timestamp()
        save()
