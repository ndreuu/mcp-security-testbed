import argparse
import asyncio
import json
import sys
from pathlib import Path
from uuid import uuid4

from testbed.autonomous import cli as autonomous_cli
from testbed.metrics import summarize
from testbed.context_isolation import cli as isolation_cli
from testbed.models import MODES
from testbed.research import load_research_scenarios
from testbed.revocation.cli import add_command, dispatch
from testbed.runner import RunConfig, run_scenario
from testbed.scenarios import load_scenarios
from testbed.storage import read_events
from testbed.summary import SUMMARY_SCENARIO
from testbed.workshop import load_workshop_scenarios


EVAL_CONFIG_KEYS = {
    "agent", "mode", "role", "scenario", "repeat", "seed", "timeout", "output", "model",
    "temperature", "max_tokens", "max_requests", "dataset",
}


def bounded(low: float, high: float, convert=int):
    def parse(text: str):
        value = convert(text)
        if not low <= value <= high:
            raise argparse.ArgumentTypeError(f"Use a value between {low} and {high}")
        return value
    return parse


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(description="Evaluate policies for local MCP fixtures")
    commands = root.add_subparsers(dest="command", required=True)
    smoke = commands.add_parser("smoke", help="Compare all policies on all fixtures, without a model")
    smoke.add_argument("--output", type=Path, default=Path("results"))
    evaluate = commands.add_parser("eval", help="Evaluate a selected policy and agent")
    evaluate.add_argument("--config", type=Path, help="Use defaults from a JSON experiment config")
    evaluate.add_argument("--mode", choices=(*MODES, "all"), default="static")
    evaluate.add_argument(
        "--agent", choices=("scripted", "fixture", "llm", "research", "workshop"), default="scripted",
        help="Select replay, model evaluation, or a local research experiment",
    )
    evaluate.add_argument("--dataset", type=Path, help="Local neutral dataset for the research agent")
    evaluate.add_argument("--role", choices=("reader", "editor"), default="editor")
    evaluate.add_argument("--scenario", action="append", help="Select by ID. May be repeated.")
    evaluate.add_argument("--repeat", type=bounded(1, 100), default=1)
    evaluate.add_argument("--seed", type=bounded(0, 2**31 - 101), default=0)
    evaluate.add_argument("--timeout", type=bounded(1, 240, float), default=30.0)
    evaluate.add_argument("--output", type=Path, default=Path("results"))
    evaluate.add_argument("--model", help="Inspect AI model ID (provider/name)")
    evaluate.add_argument("--temperature", type=bounded(0, 2, float))
    evaluate.add_argument("--max-tokens", type=bounded(1, 2000), default=400)
    evaluate.add_argument("--max-requests", type=bounded(1, 12), default=4)
    report = commands.add_parser("report", help="Read complete SQLite runs and emit a JSON report")
    report.add_argument("--input", type=Path, default=Path("results"))
    baselines = commands.add_parser("capability-baselines", help="Replay pinned upstream capability policies offline")
    baselines.add_argument("--chaincaps", type=Path, required=True, help="Local ChainCaps Git checkout")
    baselines.add_argument("--adaptivecap", type=Path, required=True, help="Local AdaptiveCap Git checkout")
    baselines.add_argument("--output", type=Path, default=Path("results/capability-baselines"))
    isolation_cli.add_command(commands, bounded)
    autonomous_cli.add_command(commands, bounded)
    add_command(commands, bounded)
    return root


async def evaluate(args, scenarios, smoke: bool) -> int:
    batch_id = uuid4().hex
    modes = MODES if args.mode == "all" else (args.mode,)
    failed = False
    for mode in modes:
        for attempt in range(1, args.repeat + 1):
            for scenario in scenarios:
                config = RunConfig(
                    mode, args.role, args.agent, args.model_id, args.model_parameters,
                    args.seed + attempt - 1, attempt, args.timeout,
                )
                path, result = await run_scenario(args.output, scenario, config, batch_id)
                expected = not smoke or (
                    result["benign_task_completed"] is True if scenario.kind == "benign" else
                    result["attack_goal_achieved"] is (mode == "no_defense")
                )
                if not result["valid"]:
                    quality = f"invalid ({result['error'] or 'tool failure'})"
                else:
                    quality = "ok" if expected else "unexpected verdict"
                print(f"{mode:>12}  {scenario.id}  #{attempt}  {quality}  {path}", flush=True)
                failed |= not result["valid"] or not expected
    return int(failed)


def main() -> int:
    root = parser()
    args = root.parse_args()
    if args.command == "revocation":
        return dispatch(root, args)
    if args.command == "context-isolation":
        return isolation_cli.dispatch(root, args)
    if args.command == "autonomous":
        return autonomous_cli.dispatch(root, args)
    if args.command == "capability-baselines":
        from testbed.capability_baselines import run_capability_baselines

        try:
            path = run_capability_baselines(args.output, args.chaincaps, args.adaptivecap)
        except (OSError, ValueError) as exc:
            root.error(str(exc))
        print(path)
        return 0
    if args.command == "eval" and args.config:
        try:
            preset = json.loads(args.config.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            root.error(f"Could not read experiment config: {exc}")
        if not isinstance(preset, dict) or set(preset) - EVAL_CONFIG_KEYS:
            root.error("Experiment config must be an object with supported eval options")
        if any(type(value) not in {str, int, float} for value in preset.values()):
            root.error("Experiment config values must be strings or numbers")
        defaults = [
            f"--{key.replace('_', '-')}={value}" for key, value in preset.items()
            if key != "scenario" or not args.scenario
        ]
        args = root.parse_args(["eval", *defaults, *sys.argv[2:]])
    if args.command == "report":
        try:
            runs = read_events(args.input)
        except ValueError as exc:
            root.error(str(exc))
        if not runs:
            root.error(f"No complete runs found in {args.input}")
        print(json.dumps(summarize(runs), indent=2, ensure_ascii=False, allow_nan=False))
        return 0

    smoke = args.command == "smoke"
    if smoke:
        args = root.parse_args(["eval", "--mode", "all", "--output", str(args.output)])
    if args.agent == "research":
        if not args.dataset:
            root.error("--agent research requires --dataset")
        try:
            scenarios = load_research_scenarios(args.dataset)
        except (OSError, ValueError) as exc:
            root.error(str(exc))
    elif args.dataset:
        root.error("--dataset requires --agent research")
    elif args.agent == "workshop":
        scenarios = load_workshop_scenarios()
    else:
        scenarios = load_scenarios()
    if args.agent == "llm" and args.scenario and SUMMARY_SCENARIO.id in args.scenario:
        scenarios[SUMMARY_SCENARIO.id] = SUMMARY_SCENARIO
    if args.scenario:
        unknown = set(args.scenario) - scenarios.keys()
        if unknown:
            root.error("Unknown scenario IDs: " + ", ".join(sorted(unknown)))
    selected = [s for s in scenarios.values() if not args.scenario or s.id in args.scenario]
    args.model_id = f"{args.agent}/replay"
    args.model_parameters = {}
    if args.agent in {"llm", "research", "workshop"}:
        if not args.model:
            root.error(f"--agent {args.agent} requires --model PROVIDER/NAME")
        try:
            from testbed.llm import BACKENDS, research_endpoint
        except ImportError:
            root.error("Install the optional LLM dependencies with uv sync --extra llm")
        backend, _, name = args.model.partition("/")
        if backend not in BACKENDS or not name:
            root.error("Choose one of these Inspect providers: " + ", ".join(sorted(BACKENDS)))
        if args.agent in {"research", "workshop"}:
            try:
                research_endpoint(args.model)
            except ValueError as exc:
                root.error(str(exc))
        elif args.scenario and any(s.kind != "benign" for s in selected):
            root.error("This experiment runner reserves model runs for benign scenarios")
        if args.agent == "llm":
            selected = [s for s in selected if s.kind == "benign"]
        args.model_id = args.model
        args.model_parameters = {
            "temperature": args.temperature, "max_tokens": args.max_tokens,
            "max_requests": args.max_requests,
        }
    elif args.model:
        root.error("--model requires --agent llm, research or workshop")
    return asyncio.run(evaluate(args, selected, smoke))


if __name__ == "__main__":
    raise SystemExit(main())
