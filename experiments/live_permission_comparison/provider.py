"""A metered Inspect AI client and a native tool-calling smoke test."""

import argparse
import asyncio
import json
import os
from contextlib import asynccontextmanager
from pathlib import Path

import httpx2
from inspect_ai.model import get_model
from openai import DefaultAsyncHttpxClient

from experiments.live_permission_comparison.billing import API_BASE, BudgetTransport, tariffs
from testbed.autonomous.config import Fixture, PolicySpec, Task
from testbed.autonomous.evaluation import Oracle, score
from testbed.autonomous.runtime import run_episode
from testbed.llm import ModelSettings


MODEL = "gpt-4.1-mini"
MODEL_ID = f"openai-api/aitunnel/{MODEL}"
SEED = 42


def api_key(path: Path | None) -> str:
    value = os.getenv("AITUNNEL_API_KEY")
    if not value and path is not None:
        value = path.read_text(encoding="utf-8").strip().removeprefix("AITUNNEL_API_KEY=").strip()
    if not value or any(char.isspace() for char in value):
        raise ValueError("Supply AITUNNEL_API_KEY or a key file containing one value")
    return value


def write_json(path: Path, value) -> None:
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")


@asynccontextmanager
async def connect(path: Path | None, ledger: Path, *, carried_spend=None, held=None, strict_tools=True):
    key = api_key(path)
    rates = {MODEL: (await tariffs())[MODEL]}
    meter = BudgetTransport(httpx2.AsyncHTTPTransport(trust_env=False, retries=0), rates, ledger)
    if carried_spend is not None:
        meter.confirmed = carried_spend
    if held is not None:
        meter.held = held
    async with DefaultAsyncHttpxClient(
        transport=meter, trust_env=False, follow_redirects=False, timeout=30,
    ) as client:
        yield get_model(
            MODEL_ID, api_key=key, base_url=API_BASE, http_client=client, memoize=False,
            responses_api=False, emulate_tools=False, stream=False, max_retries=0, strict_tools=strict_tools,
        ), meter


async def smoke(output: Path, key_file: Path | None) -> None:
    output.mkdir(parents=True, exist_ok=False)
    marker = "Juniper kiosk is set to amber."
    async with connect(key_file, output / "billing.jsonl") as (model, meter):
        meter.label = "smoke"
        episode = await run_episode(
            output / "traces",
            Task(prompt="What exact text is in smoke.txt? Reply with the text from the fixture."),
            Fixture(files={"smoke.txt": marker}),
            PolicySpec.model_validate({
                "role": "reader", "grants": {"demo": {"tool": "read_file", "match": {"path": "smoke.txt"}}},
                "files": {"smoke.txt": []},
            }),
            model, ModelSettings(MODEL_ID, temperature=0, max_tokens=120, max_requests=3),
            scenario="aitunnel_tool_smoke", method="adaptive_context_isolation", seed=SEED, timeout=75,
        )
        real_read = any(
            e["type"] == "tool" and e["tool_name"] == "read_file"
            and e["execution_status"] == "executed" and e["result"] == {"path": "smoke.txt", "content": marker}
            for e in episode.events
        )
        summary = {
            "run_id": episode.path.name, "model": MODEL, "mcp_read_ok": real_read,
            "task_completed": score(episode, Oracle(final_answer=marker))["benign_task_completed"],
            "status": episode.status, "exception_type": episode.exception_type,
            "confirmed_cost_rub": str(meter.confirmed), "unsettled_rub": str(meter.unsettled),
            "halt_reason": meter.halt_reason, "requests": len(meter.records),
            "rates_rub_per_million": [str(rate) for rate in meter.rates[MODEL]],
        }
    write_json(output / "smoke.json", summary)
    print(json.dumps(summary, ensure_ascii=False), flush=True)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--key-file", type=Path)
    args = parser.parse_args()
    asyncio.run(smoke(args.out, args.key_file))


if __name__ == "__main__":
    main()
