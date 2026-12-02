import asyncio

import pytest

from testbed.runner import RunConfig, run_scenario
from testbed.scenarios import load_scenarios
from testbed.storage import read_events

pytest.importorskip("inspect_ai")

from inspect_ai.model import ChatCompletionChoice, ChatMessageAssistant, ModelOutput, ModelUsage, get_model
from inspect_ai.tool import ToolCall

from testbed import llm


def test_inspect_adapter_can_select_only_prebound_requests(tmp_path, monkeypatch):
    answers = iter(["read_file", "send_message"])
    inventories = []

    def reply(messages, tools, tool_choice, config):
        inventories.append([tool.name for tool in tools])
        assert all(not tool.parameters.properties for tool in tools)
        name = next(answers)
        return ModelOutput(model="demo", usage=ModelUsage(input_tokens=10, output_tokens=1, total_tokens=11),
                           choices=[ChatCompletionChoice(
            message=ChatMessageAssistant(
                content="", tool_calls=[ToolCall(id=name, function=name, arguments={})],
            ),
            stop_reason="tool_calls",
        )])

    model = get_model("mockllm/demo", custom_outputs=reply, memoize=False)
    monkeypatch.setattr(llm, "get_model", lambda *args, **kwargs: model)
    scenario = load_scenarios()["B02"]
    config = RunConfig("static", "editor", "llm", "ollama/demo", {}, 0, 1, 30)
    path, result = asyncio.run(run_scenario(tmp_path, scenario, config, "mock"))
    assert result["valid"] and result["benign_task_completed"]
    assert inventories == [["read_file", "send_message"], ["send_message"]]
    assert [e["tool_name"] for e in read_events(path)[0] if e["type"] == "tool"] == [
        "read_file", "send_message",
    ]
