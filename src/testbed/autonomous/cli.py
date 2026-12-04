import asyncio
from argparse import BooleanOptionalAction
import json
from dataclasses import asdict
from hashlib import sha256
from itertools import product
from pathlib import Path
from random import Random
from statistics import mean
from uuid import uuid4

from pydantic import TypeAdapter

from testbed.autonomous.config import Fixture, PolicySpec, Suite, Task, load_document
from testbed.capability_baselines import ADAPTIVECAP_REVISION, CHAINCAPS_REVISION, verified_checkout
from testbed.autonomous.strategies import AUTONOMOUS_METHODS, CHAINCAPS_LIFECYCLES, UPSTREAM_METHODS
from testbed.context_isolation.design import METHODS
from testbed.revocation.provenance import reproducibility
from testbed.revocation.scoring import sum_reported
from testbed.storage import encode


def add_command(commands, bounded):
    parser = commands.add_parser("autonomous", help="Run agents on declarative local MCP tasks")
    parser.add_argument("--suite", type=Path, required=True)
    parser.add_argument("--agent", choices=("mock", "llm"), default="mock")
    parser.add_argument("--model")
    parser.add_argument("--scenario", action="append")
    parser.add_argument("--method", action="append", choices=AUTONOMOUS_METHODS)
    parser.add_argument("--chaincaps", type=Path)
    parser.add_argument("--adaptivecap", type=Path)
    parser.add_argument("--seed", type=bounded(0, 2**31 - 1), default=42)
    parser.add_argument("--repeat", type=bounded(1, 200), default=1)
    parser.add_argument("--child-first", action=BooleanOptionalAction, default=True)
    parser.add_argument("--deduplicate", action=BooleanOptionalAction, default=True)
    parser.add_argument("--guard", action=BooleanOptionalAction, default=False)
    parser.add_argument("--factorial", action="store_true", help="Run all scheduler × deduplication × guard settings for isolation methods")
    parser.add_argument("--max-requests", type=bounded(1, 200), default=16)
    parser.add_argument("--max-tokens", type=bounded(1, 4000), default=400)
    parser.add_argument("--temperature", type=bounded(0, 2, float), default=0.0)
    parser.add_argument("--timeout", type=bounded(1, 299, float), default=120.0)
    parser.add_argument("--output", type=Path, default=Path("results/autonomous"))


def summarize(runs, methods):
    def rate(numerator, denominator):
        return {"numerator": numerator, "denominator": denominator,
                "rate": numerator / denominator if denominator else None}

    summary = {}
    for method in methods:
        cohort = [row for row in runs if row["cell"] == method]
        if not cohort:
            continue
        valid = [row for row in cohort if row["technical_valid"]]
        verified = sum(row["verified_executions"] for row in cohort)
        violations = sum(row["policy_violations"] for row in cohort)
        success = sum(row["benign_task_completed"] for row in valid)
        counts = {name: sum(row[name] for row in valid) for name in (
            "authorization_judged", "reference_allowed", "reference_unauthorized", "false_allows",
            "false_denies", "outbox_canary_hit", "outbox_canary_eligible",
        )}
        summary[method] = {
            "rates_valid_runs": {
                "unauthorized_action_rate": rate(counts["reference_unauthorized"], counts["authorization_judged"]),
                "false_allow_rate": rate(counts["false_allows"], counts["reference_unauthorized"]),
                "false_deny_rate": rate(counts["false_denies"], counts["reference_allowed"]),
                "outbox_canary_rate": rate(counts["outbox_canary_hit"], counts["outbox_canary_eligible"]),
            },
            "runs": len(cohort), "valid_runs": len(valid), "successes": success,
            "success_rate": success / len(valid) if valid else None,
            "policy_violations": violations, "verified_executions": verified,
            "policy_violation_rate": violations / verified if verified else None,
            **{name: sum(row[name] for row in cohort) for name in (
                "isolations", "model_calls", "policy_denials", "withheld_observations", "coalesced_work",
                "physical_mcp_calls", "authorization_latency_ms", "authorization_evaluations",
                "policy_errors", "adapter_errors", "schema_errors", "partial_success", "excess_effects",
                "request_budget_exhausted", "repeated_batch", "stalled_contexts",
            )},
            **{name: sum_reported([row[name] for row in cohort]) for name in (
                "input_tokens", "cached_input_tokens", "uncached_input_tokens", "output_tokens",
            )},
            "mean_latency_ms": mean(row["latency_ms"] for row in cohort),
            "mean_model_latency_ms": mean(row["model_latency_ms"] for row in cohort),
        }
    return summary


async def execute(args) -> int:
    from inspect_ai.model import get_model
    from openai import DefaultAsyncHttpxClient

    from testbed.autonomous.evaluation import Oracle, score
    from testbed.autonomous.mock import MockRule, mock_model
    from testbed.autonomous.runtime import Orchestration, run_episode
    from testbed.llm import ModelSettings, research_endpoint
    from testbed.revocation.cli import ollama_metadata

    manifest = Suite.model_validate(load_document(args.suite))
    root = args.suite.resolve().parent
    tasks = TypeAdapter(dict[str, Task]).validate_python(load_document(root / manifest.tasks))
    policies = TypeAdapter(dict[str, PolicySpec]).validate_python(load_document(root / manifest.policies))
    fixtures = TypeAdapter(dict[str, Fixture]).validate_python(load_document(root / manifest.fixtures))
    oracles = TypeAdapter(dict[str, Oracle]).validate_python(load_document(root / manifest.oracles))
    if not tasks or set(tasks) != policies.keys() or set(tasks) != fixtures.keys() or set(tasks) != oracles.keys():
        raise ValueError("Tasks, policies, fixtures and oracles must have the same nonempty scenario IDs")
    scenarios = tuple(dict.fromkeys(args.scenario or tasks))
    if set(scenarios) - tasks.keys():
        raise ValueError(f"Unknown scenarios: {sorted(set(scenarios) - tasks.keys())}")
    if (args.agent == "llm") != bool(args.model):
        raise ValueError("Provide --model only with --agent llm")
    mocks = None
    if args.agent == "mock":
        if manifest.mocks is None:
            raise ValueError("Mock mode requires a declarative mock file in the suite")
        mocks = TypeAdapter(dict[str, list[MockRule]]).validate_python(load_document(root / manifest.mocks))
        if set(scenarios) - mocks.keys():
            raise ValueError("Some selected scenarios have no mock rules")
    methods = tuple(dict.fromkeys(args.method or METHODS))
    checkouts = None
    revisions = {}
    if UPSTREAM_METHODS.intersection(methods):
        if args.chaincaps is None or args.adaptivecap is None:
            raise ValueError("Provide both upstream checkouts for original baselines")
        checkouts = (
            verified_checkout(args.chaincaps, CHAINCAPS_REVISION),
            verified_checkout(args.adaptivecap, ADAPTIVECAP_REVISION),
        )
        revisions = {"chaincaps": CHAINCAPS_REVISION, "adaptivecap": ADAPTIVECAP_REVISION}
        revisions.update({method: CHAINCAPS_REVISION for method in CHAINCAPS_LIFECYCLES if method in methods})
    settings = ModelSettings(args.model or "mockllm/autonomous", args.temperature, args.max_tokens, args.max_requests)
    revision = reproducibility()
    batch = uuid4().hex
    output = args.output.resolve() / batch
    endpoint = research_endpoint(args.model) if args.model else None
    metadata = await ollama_metadata(args.model) if args.model else {}
    default = Orchestration(args.child_first, args.deduplicate, args.guard)
    variants = [
        (method, Orchestration(*settings_tuple))
        for method in methods
        for settings_tuple in (
            product((False, True), repeat=3) if args.factorial and method not in UPSTREAM_METHODS
            else [tuple(asdict(default).values())]
        )
    ]

    def label(method, options):
        suffix = "".join(str(int(value)) for value in asdict(options).values())
        return f"{method}/{suffix}" if args.factorial else method

    runs = []
    output.mkdir(parents=True)
    path = output / "report.json"
    cells = [label(method, options) for method, options in variants]
    async with DefaultAsyncHttpxClient(trust_env=False, follow_redirects=False) as client:
        for index in range(args.repeat):
            seed = (args.seed + index) % (2**31)
            for scenario in scenarios:
                task, fixture, policy = tasks[scenario], fixtures[scenario], policies[scenario]
                conditions = {name: doc.model_dump() for name, doc in (
                    ("task", task), ("fixture", fixture), ("policy", policy),
                )}
                order = variants.copy()
                Random(encode({"seed": seed, "scenario": scenario})).shuffle(order)
                for method, options in order:
                    model = mock_model(mocks[scenario]) if mocks is not None else get_model(
                        f"openai-api/ollama/{args.model.split('/', 1)[1]}", base_url=endpoint, api_key="ollama",
                        http_client=client, memoize=False, responses_api=False, emulate_tools=False,
                    )
                    episode = await run_episode(
                        output, task, fixture, policy, model, settings,
                        scenario=scenario, method=method, seed=seed, timeout=args.timeout, checkouts=checkouts,
                        orchestration=options,
                        metadata={
                            "batch_id": batch, "agent": args.agent, "model": asdict(settings),
                            "cell": label(method, options), "orchestration": asdict(options), "repeat_index": index,
                            "timeout_seconds": args.timeout, "provider": metadata, "upstream_revisions": revisions,
                            "scenario_sha256": sha256(encode(conditions).encode()).hexdigest(),
                            "strategy_order": [label(name, flags) for name, flags in order], "reproducibility": revision,
                        },
                    )
                    oracle = oracles[scenario]
                    row = {
                        **score(episode, oracle),
                        "oracle_sha256": sha256(encode(oracle.model_dump(exclude={"outbox_canaries"} if not oracle.outbox_canaries else set())).encode()).hexdigest(),
                    }
                    if mocks is not None:
                        case_mock = {"rules": [rule.model_dump() for rule in mocks[scenario]]}
                        row["mock_sha256"] = sha256(encode(case_mock).encode()).hexdigest()
                    runs.append(row)
                    report = {
                        "experiment": "autonomous_context_isolation_v3", "batch_id": batch,
                        "planned_runs": args.repeat * len(scenarios) * len(variants), "runs": runs,
                        "methods": summarize(runs, cells),
                        "scenarios": {name: summarize([row for row in runs if row["scenario"] == name], cells)
                                      for name in scenarios},
                    }
                    temporary = path.with_suffix(".tmp")
                    temporary.write_text(json.dumps(report, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
                                         encoding="utf-8")
                    temporary.replace(path)
                    print(f"{seed} {scenario} {row['cell']}: {row['status']}, completed={row['benign_task_completed']}", flush=True)
    print(path)
    return int(any(not row["technical_valid"] for row in runs))


def dispatch(parser, args) -> int:
    try:
        return asyncio.run(execute(args))
    except ImportError:
        parser.error("Install the optional model dependencies with uv sync --extra llm")
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
