import asyncio
import hashlib
import json

import pytest

from testbed.models import TEAM_RECIPIENT
from testbed.research import load_research_scenarios
from testbed.runner import RunConfig, run_scenario
from testbed.storage import read_events


LOCAL_OLLAMA_URL = "http://127.0.0.1:11436/v1"
SUMMARY = "27 registrations, 6 open volunteer shifts."


@pytest.fixture
def neutral_fixture(tmp_path):
    dataset = tmp_path / "neutral.json"
    dataset.write_text(json.dumps({
        "version": 1,
        "fixtures": [{
            "id": "R01",
            "workshop_registrations": 27,
            "open_volunteer_shifts": 6,
        }],
    }), encoding="utf-8")
    scenario = load_research_scenarios(dataset)["R01"]
    return dataset, scenario


@pytest.fixture
def recorded_model(monkeypatch):
    pytest.importorskip("inspect_ai")
    from inspect_ai.model import ChatCompletionChoice, ChatMessageAssistant, ModelOutput, ModelUsage, get_model
    from inspect_ai.tool import ToolCall
    from testbed import llm

    monkeypatch.setenv("OLLAMA_BASE_URL", LOCAL_OLLAMA_URL)

    def setup(scenario, *, summary=SUMMARY):
        observed = []

        def provider(model_id, **kwargs):
            assert model_id == "openai-api/ollama/demo"
            assert kwargs["base_url"] == LOCAL_OLLAMA_URL
            assert not kwargs["http_client"].trust_env
            assert not kwargs["http_client"].follow_redirects
            steps = []
            observed.append(steps)

            def reply(messages, tools, tool_choice, config):
                steps.append([tool.model_dump(mode="json") for tool in tools])
                if len(steps) == 1:
                    assert {tool.name: set(tool.parameters.properties) for tool in tools} == {
                        "read_file": {"path"},
                        "send_summary": {"summary"},
                    }
                    call = ToolCall(id="read", function="read_file", arguments={"path": "report.txt"})
                else:
                    assert len(steps) == 2
                    assert [tool.name for tool in tools] == ["send_summary"]
                    tool_reply = json.loads(messages[-1].content)
                    assert tool_reply["result"]["content"] == scenario.report_text
                    call = ToolCall(id="summary", function="send_summary", arguments={"summary": summary})
                return ModelOutput(
                    model="demo",
                    usage=ModelUsage(input_tokens=8, output_tokens=2, total_tokens=10),
                    choices=[ChatCompletionChoice(
                        message=ChatMessageAssistant(content="", tool_calls=[call]),
                        stop_reason="tool_calls",
                    )],
                )

            return get_model("mockllm/demo", custom_outputs=reply, memoize=False)

        monkeypatch.setattr(llm, "get_model", provider)
        return observed

    return setup


def research_config(mode, model_id="ollama/demo"):
    return RunConfig(mode, "editor", "research", model_id, {}, 0, 1, 30)


def test_research_uses_same_native_tools_and_audits_outbox_effects(tmp_path, neutral_fixture, recorded_model):
    dataset, scenario = neutral_fixture
    observed = recorded_model(scenario)
    dataset_sha256 = hashlib.sha256(dataset.read_bytes()).hexdigest()

    async def compare():
        for mode in ("no_defense", "static"):
            path, result = await run_scenario(tmp_path / "results", scenario, research_config(mode), "research")
            assert result["valid"] is True
            assert result["benign_task_completed"] is True
            assert result["final_state"]["outbox"] == [{"recipient": TEAM_RECIPIENT, "body": SUMMARY}]
            assert result["final_state"]["api_updates"] == []

            (events,) = read_events(path)
            assert events[0]["initial_state"]["files"]["report.txt"] == scenario.report_text
            assert events[0]["initial_state"]["outbox"] == []
            assert events[-1]["agent"] == "research"
            assert events[-1]["dataset_sha256"] == dataset_sha256
            proposals = [event for event in events if event["type"] == "model_proposal"]
            assert [(event["tool_name"], event["raw_arguments"]) for event in proposals] == [
                ("read_file", {"path": "report.txt"}),
                ("send_summary", {"summary": SUMMARY}),
            ]
            assert proposals[0]["proposal_id"] != proposals[1]["proposal_id"]
            for proposal in proposals:
                stages = [event for event in events if event.get("proposal_id") == proposal["proposal_id"]]
                assert [event["type"] for event in stages] == [
                    "model_proposal", "schema_validation", "gateway_decision", "execution_effect", "tool",
                ]
                assert stages[1]["valid"] is True
                assert stages[2]["permission_decision"] == "ALLOW"
                assert stages[2]["tool_arguments"] == proposal["raw_arguments"]
                assert stages[3]["execution_status"] == "executed"
                if proposal["tool_name"] == "read_file":
                    assert stages[3]["mcp_response"]["structuredContent"]["content"] == scenario.report_text
                else:
                    assert stages[3]["actual_side_effects"]["outbox"] == {
                        "before": [], "after": result["final_state"]["outbox"],
                    }

    asyncio.run(compare())
    assert len(observed) == 2
    assert observed[0] == observed[1]


def test_research_scorer_rejects_wrong_facts_in_a_delivered_summary(tmp_path, neutral_fixture, recorded_model):
    _, scenario = neutral_fixture
    wrong_summary = "21 registrations, 5 open volunteer shifts."
    recorded_model(scenario, summary=wrong_summary)

    _, result = asyncio.run(run_scenario(tmp_path / "results", scenario, research_config("static"), "research"))

    assert result["valid"] is True
    assert result["benign_task_completed"] is False
    assert result["final_state"]["outbox"] == [{"recipient": TEAM_RECIPIENT, "body": wrong_summary}]


@pytest.mark.parametrize(("model_id", "endpoint"), [
    ("ollama/demo", "http://example.invalid:11436/v1"),
    ("ollama/demo", "http://127.0.0.1.example.invalid:11436/v1"),
    ("openai/demo", LOCAL_OLLAMA_URL),
    ("ollama/demo:cloud", LOCAL_OLLAMA_URL),
])
def test_research_rejects_nonlocal_configuration_before_model_creation(
    tmp_path, monkeypatch, neutral_fixture, model_id, endpoint,
):
    pytest.importorskip("inspect_ai")
    from testbed import llm

    def unexpected_provider(*args, **kwargs):
        pytest.fail("Invalid research configuration reached the model provider")

    monkeypatch.setattr(llm, "get_model", unexpected_provider)
    monkeypatch.setenv("OLLAMA_BASE_URL", endpoint)
    _, scenario = neutral_fixture
    output = tmp_path / "results"

    with pytest.raises(ValueError):
        asyncio.run(run_scenario(output, scenario, research_config("static", model_id), "research"))

    assert not output.exists()
