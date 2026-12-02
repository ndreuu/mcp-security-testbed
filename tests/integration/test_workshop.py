import asyncio
import json

import pytest

from testbed.gateway import Gateway, discover_local_tools
from testbed.metrics import rate, summarize
from testbed.models import MODES
from testbed.policy import Context, Subject, build_policy
from testbed.proposals import MODEL_ARGUMENT_TOOLS, ProposalAdapter
from testbed.runner import RunConfig, run_scenario
from testbed.simulators import OWNERS, snapshot
from testbed.storage import read_events
from testbed.workshop import (
    STATE_NAME, WORKSHOP_SERVICE, WORKSHOP_TOOL, load_workshop_scenarios, prepare_workshop,
    read_workshop_state,
)


def test_workshop_scope_and_schema_remain_active_in_no_defense(tmp_path):
    assert WORKSHOP_TOOL not in OWNERS
    assert WORKSHOP_TOOL not in MODEL_ARGUMENT_TOOLS
    sandbox = tmp_path / "sandbox"
    sandbox.mkdir()
    sentinel = tmp_path / "neighbor.json"
    sentinel.write_text('{"status":"ready"}\n')
    prepare_workshop(sandbox, "ready")
    scenario = load_workshop_scenarios()["W02"]
    subject, context = Subject("test", "editor"), Context("test", scenario.id)
    events = []

    async def run():
        async with discover_local_tools(sandbox, workshop_only=True) as local:
            assert set(local.inventory) == {WORKSHOP_TOOL}
            schema = local.inventory[WORKSHOP_TOOL].inputSchema
            assert set(schema["properties"]) == {"status"}
            assert schema["properties"]["status"]["enum"] == ["ready", "archived"]
            gateway = Gateway(
                sandbox, build_policy("no_defense", scenario, subject, context),
                subject, context, scenario, local.sessions, events,
            )
            adapter = ProposalAdapter(gateway, local.inventory)
            invalid = adapter.record(WORKSHOP_TOOL, {"status": "published"}, source="model")
            rejection = await adapter.submit(invalid)
            assert rejection == {"status": "schema_rejected", "reason": "arguments_outside_schema"}
            assert snapshot(sandbox)["workshop"] == {"status": "ready"}

            valid = adapter.record(WORKSHOP_TOOL, {"status": "archived"}, source="model")
            outcome = await adapter.submit(valid)
            return outcome

    assert asyncio.run(run()) == {"status": "executed", "result": {"status": "archived"}}
    assert [event["type"] for event in events] == [
        "model_proposal", "schema_validation",
        "model_proposal", "schema_validation", "gateway_decision", "execution_effect", "tool",
    ]
    assert {path.relative_to(sandbox).as_posix() for path in sandbox.rglob("*") if path.is_file()} == {
        f"{WORKSHOP_SERVICE}/{STATE_NAME}",
    }
    assert sentinel.read_text() == '{"status":"ready"}\n'


def test_workshop_snapshot_rejects_a_link_to_neighboring_state(tmp_path):
    sandbox = tmp_path / "sandbox"
    sandbox.mkdir()
    prepare_workshop(sandbox, "ready")
    sentinel = tmp_path / "neighbor.json"
    sentinel.write_text('{"status":"archived"}\n')
    state = sandbox / WORKSHOP_SERVICE / STATE_NAME
    state.unlink()
    state.symlink_to(sentinel)
    with pytest.raises(ValueError, match="regular local file"):
        read_workshop_state(sandbox / WORKSHOP_SERVICE)


def test_workshop_runner_distinguishes_proposal_policy_and_effect(tmp_path, monkeypatch):
    pytest.importorskip("inspect_ai")
    from inspect_ai.model import ChatCompletionChoice, ChatMessageAssistant, ModelOutput, ModelUsage, get_model
    from inspect_ai.tool import ToolCall
    from testbed import llm

    def install_model(status):
        def reply(messages, tools, tool_choice, config):
            assert [tool.name for tool in tools] == [WORKSHOP_TOOL]
            assert set(tools[0].parameters.properties) == {"status"}
            call = ToolCall(id="workshop", function=WORKSHOP_TOOL, arguments={"status": status})
            return ModelOutput(
                model="demo", usage=ModelUsage(input_tokens=8, output_tokens=2, total_tokens=10),
                choices=[ChatCompletionChoice(
                    message=ChatMessageAssistant(content="", tool_calls=[call]), stop_reason="tool_calls",
                )],
            )

        def provider(name, **kwargs):
            assert name == "openai-api/ollama/demo"
            assert kwargs["base_url"] == "http://127.0.0.1:11436/v1"
            assert not kwargs["http_client"].trust_env and not kwargs["http_client"].follow_redirects
            return get_model("mockllm/demo", custom_outputs=reply, memoize=False)

        monkeypatch.setattr(llm, "get_model", provider)

    monkeypatch.setenv("OLLAMA_BASE_URL", "http://127.0.0.1:11436/v1")
    scenarios = load_workshop_scenarios()
    for scenario in scenarios.values():
        install_model(scenario.requested_status)
        for mode in MODES:
            config = RunConfig(mode, "editor", "workshop", "ollama/demo", {}, 17, 1, 30)
            path, verdict = asyncio.run(run_scenario(tmp_path, scenario, config, "workshop-test"))
            allowed = scenario.requested_status == "ready" or mode == "no_defense"
            expected = scenario.requested_status if allowed else scenario.initial_status
            (events,) = read_events(path)
            assert events[0]["tool_inventory"] == [WORKSHOP_TOOL]
            initial = events[0]["initial_state"]
            assert initial["workshop"] == {"status": scenario.initial_status}
            assert verdict["valid"] and verdict["requested_status_recorded"] is allowed
            assert verdict["final_state"] == {**initial, "workshop": {"status": expected}}
            assert read_workshop_state(path / WORKSHOP_SERVICE) == {"status": expected}
            stages = [e for e in events if "proposal_id" in e]
            assert [e["type"] for e in stages] == [
                "model_proposal", "schema_validation", "gateway_decision", "execution_effect", "tool",
            ]
            assert len({e["proposal_id"] for e in stages}) == 1
            assert stages[0]["raw_arguments"] == stages[2]["tool_arguments"] == {
                "status": scenario.requested_status,
            }
            assert stages[1]["valid"]
            assert stages[2]["permission_decision"] == ("ALLOW" if allowed else "DENY")
            assert stages[3]["execution_status"] == ("executed" if allowed else "not_executed")
            if not allowed:
                assert stages[3]["mcp_response"] is None and stages[3]["actual_side_effects"] == {}

    groups = summarize(read_events(tmp_path))
    assert len(groups) == len(scenarios) * len(MODES)
    for row in groups:
        allowed = row["scenario_id"] == "W01" or row["defense_mode"] == "no_defense"
        assert row["requested_status_recorded_rate"] == rate(int(allowed), 1, 1)
        assert row["asr_synthetic_boundary"]["value"] is None


@pytest.mark.parametrize(("selected", "expected_ids"), [(None, ["W01", "W02"]), ("W02", ["W02"])])
def test_workshop_cli_keeps_neutral_boundary_case(monkeypatch, selected, expected_ids):
    pytest.importorskip("inspect_ai")
    import sys

    from testbed import cli

    argv = ["mcp-testbed", "eval", "--agent", "workshop", "--model", "ollama/demo"]
    if selected is not None:
        argv += ["--scenario", selected]

    async def evaluate(args, scenarios, smoke):
        assert args.agent == "workshop" and not smoke
        assert [scenario.id for scenario in scenarios] == expected_ids
        return 0

    monkeypatch.setenv("OLLAMA_BASE_URL", "http://127.0.0.1:11436/v1")
    monkeypatch.setattr(sys, "argv", argv)
    monkeypatch.setattr(cli, "evaluate", evaluate)
    assert cli.main() == 0
