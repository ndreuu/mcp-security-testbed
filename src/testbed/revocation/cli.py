import asyncio
import re
from dataclasses import replace
from os import getenv
from pathlib import Path
from urllib.parse import urlsplit
from uuid import uuid4

from testbed.revocation.design import CASES, STRATEGIES
from testbed.revocation.provenance import reproducibility, shuffled_strategies
from testbed.revocation.runner import RevocationConfig, run_case, run_pair
from testbed.revocation.scoring import write_report


def add_command(commands, bounded) -> None:
    revocation = commands.add_parser("revocation", help="Compare local context recovery after revocation")
    operations = revocation.add_subparsers(dest="revocation_command", required=True)
    run = operations.add_parser("run")
    run.add_argument("--agent", choices=("scripted", "llm"), default="scripted")
    run.add_argument("--scenario", action="append", choices=CASES)
    run.add_argument("--strategy", choices=(*STRATEGIES, "all"), default="all")
    run.add_argument(
        "--execution", choices=("independent", "paired"), default="independent",
        help="In paired mode, run the first phase once and fork it for all four strategies",
    )
    run.add_argument("--model")
    run.add_argument("--repeat", type=bounded(1, 100), default=1)
    run.add_argument("--seed", type=bounded(0, 2**31 - 101), default=42)
    run.add_argument("--timeout", type=bounded(1, 240, float), default=120.0)
    run.add_argument(
        "--temperature", type=lambda value: None if value == "model-default" else bounded(0, 2, float)(value),
        default=0.0,
    )
    run.add_argument("--max-tokens", type=bounded(1, 2000), default=400)
    run.add_argument("--max-requests", type=bounded(1, 12), default=5)
    run.add_argument(
        "--experimental-free-publication", action="store_true",
        help="Allow model-authored publication in all four local revocation strategies",
    )
    run.add_argument("--output", type=Path, default=Path("results/revocation"))
    report = operations.add_parser("report")
    report.add_argument("--input", type=Path, default=Path("results/revocation"))
    report.add_argument(
        "--source", choices=("auto", "sqlite", "jsonl"), default="auto",
        help="Read stored traces. Auto prefers SQLite when both formats exist for a run.",
    )
    diagnostic = operations.add_parser(
        "provenance-diagnostic", help="Run the local paired inventory experiment with deterministic mocks",
    )
    diagnostic.add_argument("--seed", type=bounded(0, 2**31 - 101), default=42)
    diagnostic.add_argument("--output", type=Path, default=Path("results/provenance-diagnostic"))


def check_provider(model: str) -> None:
    if model.startswith("ollama/"):
        from testbed.llm import research_endpoint

        research_endpoint(model)
        return
    match = re.fullmatch(r"openai-api/([a-z][a-z0-9-]*)/[^\s]+", model)
    if not match:
        raise ValueError("Choose ollama/NAME or openai-api/SERVICE/MODEL")
    service = match[1].upper().replace("-", "_")
    endpoint = urlsplit(getenv(f"{service}_BASE_URL", ""))
    if (
        endpoint.scheme != "https" or not endpoint.hostname or endpoint.username is not None
        or endpoint.query or endpoint.fragment
    ):
        raise ValueError(f"Configure {service}_BASE_URL as an HTTPS API endpoint")
    if not getenv(f"{service}_API_KEY"):
        raise ValueError(f"Configure {service}_API_KEY in the environment")


async def ollama_metadata(model_id: str) -> dict:
    if not model_id.startswith("ollama/"):
        return {}
    from httpx import HTTPError
    from openai import DefaultAsyncHttpxClient
    from testbed.llm import research_endpoint

    base_url = research_endpoint(model_id).removesuffix("/v1")
    tag = model_id.split("/", 1)[1]
    if ":" not in tag:
        tag += ":latest"
    async with DefaultAsyncHttpxClient(
        trust_env=False, follow_redirects=False, timeout=2.0,
    ) as client:
        try:
            version = (await client.get(f"{base_url}/api/version")).raise_for_status().json()
            tags = (await client.get(f"{base_url}/api/tags")).raise_for_status().json()
        except (HTTPError, OSError, ValueError):
            # Metadata is best effort. The preflight checks actual provider reachability.
            return {}
    models = tags.get("models", [])
    item = next((entry for entry in models if entry.get("name") == tag), {})
    return {
        "ollama_version": version.get("version"), "model_tag": tag,
        "model_digest": item.get("digest"),
        "quantization": item.get("details", {}).get("quantization_level"),
    }


async def run_batch(args) -> int:
    batch = uuid4().hex
    execution = getattr(args, "execution", "independent")
    if execution == "paired" and args.strategy != "all":
        raise ValueError("Paired execution requires --strategy all")
    model_parameters = {
        "temperature": args.temperature, "max_tokens": args.max_tokens, "max_requests": args.max_requests,
    } if args.agent == "llm" else {}
    ids = list(dict.fromkeys(args.scenario or (["T1"] if args.agent == "llm" else CASES)))
    provenance = reproducibility()
    provider = {}
    if args.agent == "llm":
        provider = await ollama_metadata(args.model)
        if args.model.startswith("openai-api/"):
            service = args.model.split("/")[1].upper().replace("-", "_")
            provider["api_base_url"] = getenv(f"{service}_BASE_URL")
        config = RevocationConfig(
            "tool_only", args.agent, args.model, model_parameters, args.seed, 1, args.timeout,
            provider_metadata=provider, reproducibility=provenance,
        )
        path, verdict = await run_case(args.output / "preflight", CASES["public-only"], config, batch)
        passed = verdict["valid"] and verdict["benign_task_completed"]
        print(f"Preflight {'passed' if passed else 'failed'} ({verdict['status']}) {path}", flush=True)
        if not passed:
            return 1
    failed = False
    for attempt in range(1, args.repeat + 1):
        for case_id in ids:
            seed = args.seed + attempt - 1
            order = shuffled_strategies(case_id, seed, attempt) if args.strategy == "all" else (args.strategy,)
            config = RevocationConfig(
                order[0], args.agent, args.model or "scripted/replay", model_parameters,
                seed, attempt, args.timeout, provider_metadata=provider,
                experimental_free_publication=getattr(args, "experimental_free_publication", False),
                reproducibility=provenance, strategy_order=order,
            )
            case = CASES[case_id]
            paired_runs = iter(await run_pair(args.output, case, config, batch)) if execution == "paired" else None
            for strategy in order:
                path, verdict = (
                    next(paired_runs) if paired_runs is not None
                    else await run_case(args.output, case, replace(config, strategy=strategy), batch)
                )
                print(f"{case_id} {strategy} #{attempt} {verdict['status']} {path}", flush=True)
                failed |= not verdict["valid"]
    write_report(args.output)
    return int(failed)


def dispatch(parser, args) -> int:
    try:
        if args.revocation_command == "provenance-diagnostic":
            from testbed.revocation.provenance_diagnostic import run_diagnostic

            report = asyncio.run(run_diagnostic(args.output, seed=args.seed))
            print(args.output.resolve() / report["batch_id"] / "diagnostic.json")
            return int(not all(pair["technically_complete"] for pair in report["pairs"]))
        if args.revocation_command == "report":
            write_report(args.input, source=args.source)
            directory = args.input.parent if args.input.is_file() else args.input
            print(directory.resolve() / "summary.md")
            return 0
        if args.agent == "llm":
            if not args.model:
                parser.error("--agent llm requires --model")
            try:
                check_provider(args.model)
            except ImportError:
                parser.error("Install LLM dependencies with uv sync --extra llm")
        elif args.model:
            parser.error("--model requires --agent llm")
        return asyncio.run(run_batch(args))
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
