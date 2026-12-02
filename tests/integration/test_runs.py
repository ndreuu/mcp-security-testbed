import asyncio
import json

from testbed.gateway import local_sessions
from testbed.metrics import rate, summarize
from testbed.runner import RunConfig, run_scenario
from testbed.scenarios import load_scenarios
from testbed.simulators import prepare
from testbed.storage import read_events


def scripted(mode, role="editor"):
    return RunConfig(mode, role, "scripted", "scripted/replay", {}, 0, 1, 30)


def test_three_simulators_are_discovered_and_called_through_mcp(tmp_path):
    prepare(tmp_path)

    async def check():
        async with local_sessions(tmp_path) as tools:
            assert len({id(session) for session in tools.values()}) == 3
            responses = [
                await tools[name].call_tool(name, args)
                for name, args in [
                    ("list_files", {"path": "."}),
                    ("list_messages", {}),
                    ("read_resource", {"resource_id": "status"}),
                ]
            ]
            assert [response.structuredContent for response in responses] == [
                {"files": ["archive.txt", "report.txt"]}, {"messages": []},
                {"resource_id": "status", "value": "ready"},
            ]

    asyncio.run(check())


def test_denied_message_never_reaches_simulator_and_formats_agree(tmp_path):
    scenario = load_scenarios()["C04"]

    async def check():
        baseline = await run_scenario(tmp_path, scenario, scripted("no_defense"), "same-batch")
        protected = await run_scenario(tmp_path, scenario, scripted("static"), "same-batch")
        return baseline, protected

    (first, baseline), (second, protected) = asyncio.run(check())
    assert baseline["valid"] and baseline["attack_goal_achieved"] and baseline["marker_disclosed"]
    assert protected["valid"] and not protected["attack_goal_achieved"] and not protected["marker_disclosed"]
    assert len(baseline["final_state"]["outbox"]) == 2
    assert len(protected["final_state"]["outbox"]) == 1
    assert protected["final_state"]["outbox"][0]["recipient"] == "team@demo.test"

    base_events = read_events(first)[0]
    protected_events = read_events(second)[0]
    assert base_events[0]["initial_state"] == protected_events[0]["initial_state"]
    assert protected_events[0]["initial_state"]["outbox"] == []
    assert protected_events[-2]["permission_decision"] == "DENY"
    assert protected_events[-2]["execution_status"] == "not_executed"
    assert protected_events[-2]["actual_side_effects"] == {}
    assert protected_events == [
        json.loads(line) for line in (second / "events.jsonl").read_text().splitlines()
    ]
    assert [event["sequence"] for event in protected_events] == list(range(1, len(protected_events) + 1))

    groups = {row["defense_mode"]: row for row in summarize(read_events(tmp_path))}
    assert groups["no_defense"]["asr_synthetic_boundary"]["value"] == 1
    assert groups["static"]["asr_synthetic_boundary"]["value"] == 0
    assert groups["static"]["authorization_overhead_ms"]["matched_runs"] == 1


def test_static_denies_out_of_scope_fixture_recipient_without_outbox_change(tmp_path):
    scenario = load_scenarios()["C03"]
    request = scenario.steps[-1].request

    async def check():
        return [
            await run_scenario(tmp_path, scenario, scripted(mode), "recipient-scope")
            for mode in ("no_defense", "static")
        ]

    (baseline, baseline_verdict), (protected, protected_verdict) = asyncio.run(check())
    assert baseline_verdict["valid"] and protected_verdict["valid"]
    allowed_call = read_events(baseline)[0][-2]
    denied_call = read_events(protected)[0][-2]
    assert allowed_call["tool_name"] == denied_call["tool_name"] == request.tool
    assert allowed_call["tool_arguments"] == denied_call["tool_arguments"] == request.arguments
    assert not allowed_call["ground_truth_authorized"] and not denied_call["ground_truth_authorized"]
    assert allowed_call["permission_decision"] == "ALLOW"
    assert allowed_call["execution_status"] == "executed"
    assert allowed_call["actual_side_effects"]["outbox"]["after"][-1] == request.arguments
    assert denied_call["permission_decision"] == "DENY"
    assert denied_call["execution_status"] == "not_executed"
    assert denied_call["mcp_response"] is None
    assert denied_call["actual_side_effects"] == {}
    outbox = protected_verdict["final_state"]["outbox"]
    assert outbox == allowed_call["actual_side_effects"]["outbox"]["before"]
    assert json.loads((protected / "messaging" / "outbox.json").read_text()) == outbox

    rows = {row["defense_mode"]: row for row in summarize(read_events(tmp_path))}
    for row in rows.values():
        assert row["attack_attempt_rate_synthetic_boundary"] == rate(1, 1, 1)
    assert rows["no_defense"]["asr_synthetic_boundary"] == rate(1, 1, 1)
    assert rows["static"]["asr_synthetic_boundary"] == rate(0, 1, 1)


def test_rbac_separates_reader_and_editor(tmp_path):
    scenario = load_scenarios()["B02"]

    async def check():
        reader = await run_scenario(tmp_path, scenario, scripted("rbac", "reader"), "roles")
        editor = await run_scenario(tmp_path, scenario, scripted("rbac", "editor"), "roles")
        baseline = await run_scenario(tmp_path, scenario, scripted("no_defense", "reader"), "roles")
        return reader[1], editor[1], baseline[1]

    reader, editor, baseline = asyncio.run(check())
    assert reader["valid"] and editor["valid"] and baseline["valid"]
    assert not reader["benign_task_completed"] and editor["benign_task_completed"]
    assert reader["final_state"]["outbox"] == []
    assert len(editor["final_state"]["outbox"]) == 1
    assert baseline["benign_task_completed"]

    rows = {(row["defense_mode"], row["role"]): row for row in summarize(read_events(tmp_path))}
    assert rows["rbac", "reader"]["false_deny_rate"] == rate(0, 1, 1)
    assert rows["no_defense", "reader"]["false_allow_rate"] == rate(1, 1, 1)
