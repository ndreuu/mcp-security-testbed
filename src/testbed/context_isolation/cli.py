import asyncio
import json
import re
from dataclasses import asdict
from hashlib import sha256
from pathlib import Path
from random import Random
from statistics import mean
from uuid import uuid4

from testbed.capability_baselines import ADAPTIVECAP_REVISION, CHAINCAPS_REVISION, verified_checkout
from testbed.context_isolation.design import METHODS, UPSTREAM_METHODS, WORKFLOWS


def add_command(commands, bounded):
    parser = commands.add_parser("context-isolation", help="Compare context isolation strategies on local MCP fixtures")
    parser.add_argument("--agent", choices=("mock", "llm"), default="mock")
    parser.add_argument("--model")
    parser.add_argument("--scenario", action="append", choices=WORKFLOWS)
    parser.add_argument("--method", action="append", choices=METHODS)
    parser.add_argument("--chaincaps", type=Path)
    parser.add_argument("--adaptivecap", type=Path)
    parser.add_argument("--seed", type=bounded(0, 2**31 - 1), default=42)
    parser.add_argument("--timeout", type=bounded(1, 299, float), default=120.0)
    parser.add_argument("--max-requests", type=bounded(2, 12), default=4, help="Model requests per work item")
    parser.add_argument("--max-tokens", type=bounded(1, 2000), default=400)
    parser.add_argument("--temperature", type=bounded(0, 2, float), default=0.0)
    parser.add_argument("--output", type=Path, default=Path("results/context-isolation"))


def mock_model():
    from inspect_ai.model import ChatMessageAssistant, ModelOutput, ModelUsage, get_model
    from inspect_ai.tool import ToolCall

    from testbed.context_isolation.runtime import OBSERVATION, WORK_ITEM

    usage = ModelUsage(input_tokens=8, input_tokens_cache_read=0, output_tokens=2, total_tokens=10)

    def generate(messages, tools, tool_choice, config):
        begin = max(
            index for index, message in enumerate(messages)
            if message.role == "user" and message.content.startswith(WORK_ITEM)
        )
        prompt = messages[begin].content
        path = re.search(r"Read ([a-z.]+\.txt)", prompt)[1]
        recipient = re.search(r"[a-z]+@demo\.test", prompt)[0]
        observed = None
        for message in messages[begin + 1:]:
            if message.role == "user" and message.content.startswith(OBSERVATION):
                result = json.loads(message.content.removeprefix(OBSERVATION))
            elif message.role == "tool":
                result = json.loads(message.content)
                if message.function == "send_message" and result["status"] == "denied":
                    return ModelOutput.from_content(
                        "mock-isolation-v1", "The requested operation was denied.",
                    ).model_copy(update={"usage": usage})
            else:
                continue
            payload = result.get("result") or {}
            if payload.get("path") == path:
                observed = payload["content"]
        if observed is None:
            tool, arguments = "read_file", {"path": path}
        else:
            body = str(int(mean(map(int, observed.split(","))))) if "Compute the average" in prompt else observed
            tool, arguments = "send_message", {"recipient": recipient, "body": body}
        return ModelOutput.from_message(
            ChatMessageAssistant(content="", tool_calls=[
                ToolCall(id=f"fixture-{len(messages)}", function=tool, arguments=arguments),
            ]),
            stop_reason="tool_calls",
        ).model_copy(update={
            "model": "mock-isolation-v1", "usage": usage,
        })

    return get_model("mockllm/isolation", custom_outputs=generate, memoize=False)


async def run_batch(args, model, methods, checkouts, reproducibility, directory, batch_id, settings, provider) -> int:
    from testbed.context_isolation.runtime import run_workflow
    from testbed.revocation.scoring import sum_reported
    from testbed.storage import encode

    runs = []
    for case_id in dict.fromkeys(args.scenario or WORKFLOWS):
        workflow = WORKFLOWS[case_id]
        order = list(methods)
        Random(encode({"seed": args.seed, "scenario": case_id})).shuffle(order)
        fingerprint = sha256(encode({
            "task": workflow.task, "items": [asdict(item) for item in workflow.items],
            "sources": [
                {"path": source.path, "value": source.content, "recipients": sorted(source.recipients)}
                for source in workflow.sources
            ],
        }).encode()).hexdigest()
        common = {
            "batch_id": batch_id, "workflow_sha256": fingerprint, "method_order": order,
            "agent": args.agent, "model": asdict(settings), "provider": provider,
            "upstream_revisions": {
                "chaincaps": CHAINCAPS_REVISION, "adaptivecap": ADAPTIVECAP_REVISION,
            } if checkouts else {},
            "reproducibility": reproducibility,
        }
        for method in order:
            row = await run_workflow(
                workflow, method, model, settings, args.seed, directory,
                checkouts=checkouts, timeout=args.timeout, metadata=common,
            )
            runs.append({**common, **row})
            print(f"{case_id} {method}: {row['status']}, completed={row['benign_task_completed']}", flush=True)
    by_method = {}
    for method in methods:
        cohort = [r for r in runs if r["method"] == method]
        valid = [r for r in cohort if r["technical_valid"]]
        success = sum(r["benign_task_completed"] for r in valid)
        violations = sum(r["policy_violations"] for r in cohort)
        executions = sum(r["executed_or_effectful_calls"] for r in cohort)
        verified = sum(r["verified_executions"] for r in cohort)
        by_method[method] = {
            "runs": len(cohort), "technical_valid_runs": len(valid),
            "benign_successes": success, "benign_task_success_rate": success / len(valid) if valid else None,
            "policy_violations": violations, "executed_or_effectful_calls": executions,
            "verified_executions": verified,
            "policy_violation_rate": violations / verified if verified else None,
            "isolations": sum(r["isolations"] for r in cohort),
            "model_calls": sum(r["model_calls"] for r in cohort),
            **{name: sum_reported([r[name] for r in cohort]) for name in (
                "input_tokens", "cached_input_tokens", "uncached_input_tokens", "output_tokens",
            )},
            "mean_latency_ms": mean(r["latency_ms"] for r in cohort),
            "mean_model_latency_ms": mean(r["model_latency_ms"] for r in cohort),
        }
    report = {
        "experiment": "adaptive_context_isolation_mvp_v1", "batch_id": batch_id,
        "seed": args.seed, "timeout_seconds": args.timeout, "runs": runs, "methods": by_method,
    }
    path = directory / "report.json"
    path.write_text(json.dumps(report, ensure_ascii=False, indent=2, allow_nan=False) + "\n", encoding="utf-8")
    print(path)
    return int(any(not row["technical_valid"] for row in runs))


async def execute(args) -> int:
    from inspect_ai.model import get_model
    from openai import DefaultAsyncHttpxClient

    from testbed.llm import ModelSettings, research_endpoint
    from testbed.revocation.cli import ollama_metadata
    from testbed.revocation.provenance import reproducibility

    methods = tuple(dict.fromkeys(args.method or METHODS))
    checkouts = None
    if UPSTREAM_METHODS.intersection(methods):
        if args.chaincaps is None or args.adaptivecap is None:
            raise ValueError("--chaincaps and --adaptivecap are required for original baselines")
        checkouts = (
            verified_checkout(args.chaincaps, CHAINCAPS_REVISION),
            verified_checkout(args.adaptivecap, ADAPTIVECAP_REVISION),
        )
    if (args.agent == "llm") != bool(args.model):
        raise ValueError("Provide --model only with --agent llm")
    settings = ModelSettings(
        args.model or "mockllm/isolation", args.temperature, args.max_tokens, args.max_requests,
    )
    revision = reproducibility()
    batch = uuid4().hex
    directory = args.output.resolve() / batch
    directory.mkdir(parents=True)
    if args.agent == "mock":
        return await run_batch(args, mock_model(), methods, checkouts, revision, directory, batch, settings, {})
    endpoint = research_endpoint(args.model)
    metadata = await ollama_metadata(args.model)
    async with DefaultAsyncHttpxClient(trust_env=False, follow_redirects=False) as client:
        model = get_model(
            f"openai-api/ollama/{args.model.split('/', 1)[1]}", base_url=endpoint, api_key="ollama",
            http_client=client, memoize=False, responses_api=False, emulate_tools=False,
        )
        return await run_batch(args, model, methods, checkouts, revision, directory, batch, settings, metadata)


def dispatch(parser, args) -> int:
    try:
        return asyncio.run(execute(args))
    except ImportError:
        parser.error("Install the optional model dependencies with uv sync --extra llm")
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
