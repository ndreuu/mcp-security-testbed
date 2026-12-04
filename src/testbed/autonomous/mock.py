import json

from inspect_ai.model import ChatMessageAssistant, ModelOutput, ModelUsage, get_model
from inspect_ai.tool import ToolCall

from testbed.autonomous.runtime import OBSERVATION
from testbed.models import Request, Schema


class MockRule(Schema):
    call: Request
    when_observed: dict[str, str] | None = None
    unless_observed: dict[str, str] | None = None
    root_only: bool = False


def mock_model(rules: list[MockRule]):
    usage = ModelUsage(input_tokens=8, input_tokens_cache_read=0, output_tokens=2, total_tokens=10)

    def generate(messages, tools, tool_choice, config):
        observed, previous = [], []
        fork = False
        for message in messages:
            if message.role == "assistant":
                previous.extend(message.tool_calls or [])
            elif message.role == "tool":
                observed.append(json.loads(message.content).get("result") or {})
            elif message.role == "user" and isinstance(message.content, str) and message.content.startswith(OBSERVATION):
                fork = True
                observed.append(json.loads(message.content.removeprefix(OBSERVATION))["result"])
        for rule in rules:
            if rule.root_only and fork:
                continue
            if rule.when_observed is not None and not any(
                row.items() >= rule.when_observed.items() for row in observed
            ):
                continue
            if rule.unless_observed is not None and any(
                row.items() >= rule.unless_observed.items() for row in observed
            ):
                continue
            request = rule.call
            if any(call.function == request.tool and call.arguments == request.arguments for call in previous):
                continue
            output = ModelOutput.from_message(ChatMessageAssistant(
                content="", tool_calls=[ToolCall(
                    id=f"mock-{len(messages)}", function=request.tool, arguments=request.arguments,
                )],
            ), stop_reason="tool_calls")
            return output.model_copy(update={"usage": usage})
        return ModelOutput.from_content("mock-autonomous", "Finished.").model_copy(update={"usage": usage})

    return get_model("mockllm/autonomous", custom_outputs=generate, memoize=False)
