"""Plan or execute one external benchmark task."""

import argparse
import shlex
import sys
from pathlib import Path
from uuid import uuid4

if __name__ == "__main__":
    sys.dont_write_bytecode = True

if __package__:
    from .runner.executor import execute
    from .runner.models import RunSpec
    from .runner.registry import REGISTRY, build_plan
else:
    from runner.executor import execute
    from runner.models import RunSpec
    from runner.registry import REGISTRY, build_plan

ROOT = Path(__file__).resolve().parents[1]


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("list")
    run = commands.add_parser("run", allow_abbrev=False)
    for name in ("benchmark", "backend", "method", "benchmark-version", "suite", "user-task", "model"):
        run.add_argument("--" + name, required=True)
    run.add_argument("--policy-model")
    mode = run.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", action="store_true", help="Preview only (default)")
    mode.add_argument("--execute", action="store_true", help="Run the CLI, potentially incurring charges")
    args = vars(parser.parse_args(argv))
    if args.pop("command") == "list":
        print("benchmark backend version method suite")
        for key, (_, methods, _) in REGISTRY.items():
            for method in methods:
                print(*key, method, "workspace")
        return 0

    launch = args.pop("execute")
    args.pop("dry_run")
    spec = RunSpec(**args)
    try:
        plan = build_plan(spec, ROOT, uuid4().hex)
    except ValueError as exc:
        parser.error(str(exc))
    if not launch:
        print("Dry run. Working directory:", plan.execution_cwd or plan.cwd)
        print(shlex.join([*(f"{k}={v}" for k, v in plan.env.items()), *plan.argv]))
        return 0
    try:
        return execute(spec, plan)
    except OSError as exc:
        print(f"Cannot write results: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
