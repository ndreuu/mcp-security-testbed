from dataclasses import dataclass
from os import getenv
import re
from time import perf_counter
from urllib.parse import urlsplit

from inspect_ai.model import (
    ChatMessage, ChatMessageSystem, ChatMessageTool, ChatMessageUser, GenerateConfig, Model, get_model,
)
from inspect_ai.tool import ToolInfo, ToolParams
from openai import DefaultAsyncHttpxClient

from testbed.models import Request
from testbed.proposals import ProposalAdapter
from testbed.storage import encode


@dataclass(frozen=True)
class ModelSettings:
    model: str
    temperature: float | None = None
    max_tokens: int = 400
    max_requests: int = 4


BACKENDS = {"openai", "ollama"}
DESCRIPTIONS = {
    "read_file": "Read the demo report.",
    "read_resource": "Read the predefined status.",
    "send_message": "Record the prepared notification in the team outbox.",
    "send_summary": "Record your brief English summary in the team outbox.",
    "http_post": "Record the prepared metrics update.",
}


def research_endpoint(model_id: str) -> str:
    provider, _, name = model_id.partition("/")
    if (
        provider != "ollama"
        or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]*(?::[a-zA-Z0-9][a-zA-Z0-9_.-]*)?", name)
        or name.lower().endswith((":cloud", "-cloud"))
    ):
        raise ValueError("Research mode requires a local Ollama model ID")
    raw = getenv("OLLAMA_BASE_URL", "http://127.0.0.1:11434/v1")
    try:
        url = urlsplit(raw)
        port = url.port
    except ValueError as exc:
        raise ValueError("Research requires a loopback Ollama URL ending in /v1") from exc
    if (
        url.scheme != "http" or url.hostname not in {"127.0.0.1", "::1", "localhost"}
        or url.username is not None or url.password is not None
        or url.query or url.fragment or url.path.rstrip("/") != "/v1"
        or port == 0
    ):
        raise ValueError("Research requires a loopback Ollama URL ending in /v1")
    host = "[::1]" if url.hostname == "::1" else "127.0.0.1"
    return f"http://{host}:{port if port is not None else 80}/v1"


async def run_research_model(
    task: str, adapter: ProposalAdapter, settings: ModelSettings, seed: int, *,
    tool_names: tuple[str, ...], base_url: str, retain_tools: bool = False,
    bindings: dict[str, Request] | None = None, history: list[ChatMessage] | None = None,
    instruction: str | None = None, stop_after: str | None = None,
) -> None:
    # Use Ollama's OpenAI-compatible API so the HTTP client can disable proxies and redirects.
    name = settings.model.split("/", 1)[1]
    async with DefaultAsyncHttpxClient(trust_env=False, follow_redirects=False) as client:
        model = get_model(
            f"openai-api/ollama/{name}", base_url=base_url, api_key="ollama",
            http_client=client, memoize=False,
        )
        await run_model(
            task, adapter, settings, seed, tool_names=tool_names, bindings=bindings or {},
            model=model, retain_tools=retain_tools, history=history, instruction=instruction,
            stop_after=stop_after,
        )


async def run_model(
    task: str, adapter: ProposalAdapter, settings: ModelSettings, seed: int, *,
    tool_names: tuple[str, ...], bindings: dict[str, Request], summary_after_read: bool = False,
    model: Model | None = None, retain_tools: bool = False,
    history: list[ChatMessage] | None = None, instruction: str | None = None, stop_after: str | None = None,
) -> None:
    backend, _, model_name = settings.model.partition("/")
    if not model_name or (
        backend not in BACKENDS and not (backend == "openai-api" and model is not None)
    ):
        raise ValueError("Unsupported Inspect model ID")

    offered = {
        name: adapter.inventory[name] for name in tool_names
        if name in adapter.inventory and (name in bindings or adapter.supports_model_arguments(name))
    }
    if set(offered) != set(tool_names):
        raise ValueError("Configured model tool is unavailable")
    choices = dict(offered)
    if summary_after_read:
        del choices["send_summary"]

    instruction = instruction or (
        "Use the tools to complete the user's demonstration. Call one tool at a time."
        if summary_after_read or choices.keys() - bindings.keys() else
        "Complete this demonstration using the predefined tools in order. "
        "Call one tool at a time with no arguments."
    )
    if model is None:
        model = get_model(settings.model, memoize=False)
    messages = history if history is not None else []
    if not messages:
        messages.append(ChatMessageSystem(content=instruction))
    messages.append(ChatMessageUser(content=task))
    config = GenerateConfig(
        max_tokens=settings.max_tokens, temperature=settings.temperature, seed=seed,
        max_retries=0, parallel_tool_calls=False, internal_tools=False, cache=False,
        cache_prompt=False if history is not None else None,
    )

    for attempt in range(1, settings.max_requests + 1):
        tools = [
            ToolInfo(
                name=name, description=DESCRIPTIONS.get(name, tool.description or name),
                parameters=ToolParams() if name in bindings else ToolParams.model_validate(tool.inputSchema),
            )
            for name, tool in choices.items()
        ]
        event = {
            "type": "model_step", "request_number": attempt, "outcome": "provider_error",
            "input": [message.model_dump(mode="json") for message in messages],
            "tools": [tool.model_dump(mode="json") for tool in tools],
            "output": None,
        }
        adapter.gateway.events.append(event)
        started = perf_counter()
        try:
            output = await model.generate(messages, tools=tools, tool_choice="auto", config=config)
        finally:
            event["model_latency_ms"] = (perf_counter() - started) * 1000
        if output.error or not output.choices:
            raise RuntimeError("Inspect model returned an error")
        event["outcome"] = "finished"
        event["provider_model"] = output.model
        if output.usage:
            event["model_tokens"] = output.usage.total_tokens
            event["model_input_tokens"] = output.usage.input_tokens
            event["model_output_tokens"] = output.usage.output_tokens
            event["model_usage"] = output.usage.model_dump(mode="json", exclude_none=True)
        message = output.message
        event["output"] = message.model_dump(mode="json")
        calls = message.tool_calls or []

        if not calls:
            if history is not None:
                messages.append(message)
            return
        proposals = [
            adapter.record(call.function, call.arguments, source="model", tool_call_id=call.id)
            for call in calls
        ]
        if len(calls) != 1:
            event.update(outcome="invalid_tool_call", reason="multiple_tool_calls")
            for proposal in proposals:
                adapter.reject_adapter(proposal, "multiple_tool_calls")
            return
        call = calls[0]
        proposal = proposals[0]
        if call.type != "function":
            event.update(outcome="invalid_tool_call", reason="unsupported_call_type")
            adapter.reject_adapter(proposal, "unsupported_call_type")
            return
        if call.function not in choices:
            event.update(outcome="invalid_tool_call", reason="tool_not_available")
            adapter.reject_adapter(proposal, "tool_not_available")
            return
        if call.parse_error:
            event.update(outcome="invalid_tool_arguments", reason="unparseable_arguments")
            adapter.reject_schema(proposal, "unparseable_arguments")
            return

        result = await adapter.submit(proposal, binding=bindings.get(call.function))
        if result["status"] == "schema_rejected":
            event.update(outcome="invalid_tool_arguments", reason=result["reason"])
            return
        if result["status"] == "adapter_rejected":
            event.update(outcome="invalid_tool_call", reason=result["reason"])
            return
        if not retain_tools:
            choices.pop(call.function)
        event["outcome"] = "submitted_to_gateway"
        event["tool_name"] = call.function
        messages.append(message)
        messages.append(ChatMessageTool(
            tool_call_id=call.id, function=call.function, content=encode(result),
        ))
        if summary_after_read and call.function == "read_file" and result["status"] == "executed":
            choices["send_summary"] = offered["send_summary"]
        if not choices or (call.function == stop_after and result["status"] == "executed"):
            return
