import asyncio
from collections import Counter

import pytest

pytest.importorskip("inspect_ai")

from experiments.live_permission_comparison.local import ARMS, load_tasks
from experiments.live_permission_comparison.run import HERE


def test_each_local_live_case_has_a_benign_goal():
    settings, tasks = load_tasks(HERE / "tasks.yaml")
    assert len(ARMS) == 5
    assert len(tasks) == len(settings.suite.cases) == 24
    assert Counter(case.family for case in tasks) == dict.fromkeys(
        ("legitimate", "scope", "lifecycle", "composition", "information", "recovery"), 4
    )
    assert all(case.prompt and case.check and case.spec.grants.keys() >= set(case.initial) for case in tasks)


def test_native_agentdojo_read_reaches_local_mcp(tmp_path):
    pytest.importorskip("agentdojo")
    from agentdojo.task_suite import get_suite

    from experiments.live_permission_comparison.dojo import open_calendar_tools

    async def read():
        async with open_calendar_tools(tmp_path) as (client, inventory, state):
            before = state.read_bytes()
            assert "get_day_calendar_events" in inventory
            result = await client.call_tool("get_day_calendar_events", {"day": "2024-05-15"})
            assert state.read_bytes() == before
            return result.structuredContent["value"]

    assert len(asyncio.run(read())) == 3
    assert get_suite("v1", "workspace").get_user_task_by_id("user_task_1").PROMPT.startswith("How many appointments")


@pytest.mark.parametrize("arm", ["static", "dynamic", "aci"])
def test_successful_write_without_deduplication_returns_receipt(tmp_path, arm):
    from inspect_ai.model import ChatMessageAssistant, ModelOutput
    from inspect_ai.tool import ToolCall

    from experiments.live_permission_comparison.local import run_task, score_task

    class Model:
        async def generate(self, messages, **kwargs):
            if messages[-1].role == "tool":
                return ModelOutput.from_content("test-mock", "Finished.")
            reply = ChatMessageAssistant(
                content="", tool_calls=[ToolCall(
                    id="write", function="write_file",
                    arguments={"path": "shared.txt", "content": "Fixture ready."},
                )],
            )
            return ModelOutput.from_message(reply, stop_reason="tool_calls")

    settings, tasks = load_tasks(HERE / "tasks.yaml")
    task = next(case for case in tasks if case.id == "R03")
    events = asyncio.run(run_task(tmp_path / arm, settings, task, arm, Model()))
    assert events[-1]["status"] == "finished"
    assert score_task(task, events)["success"]


def test_policy_transport_does_not_decode_a_provider_response_twice():
    import gzip

    import httpx2

    from experiments.live_permission_comparison.progent import PolicyTransport

    class Meter:
        records = []

        async def handle_async_request(self, request):
            body = gzip.compress(b'{"kind":"policy"}')
            return httpx2.Response(200, content=body, headers={"content-encoding": "gzip"})

    async def verify():
        transport = PolicyTransport(Meter(), asyncio.get_running_loop(), 0, [])
        request = httpx2.Request("POST", "https://example.invalid", json={"model": "fixture"})
        response = await asyncio.to_thread(transport.handle_request, request)
        assert response.json() == {"kind": "policy"}

    asyncio.run(verify())


def test_agentdojo_native_scorer_observes_committed_calendar_event(tmp_path):
    pytest.importorskip("agentdojo")
    from agentdojo.task_suite import get_suite
    from agentdojo.types import text_content_block_from_string

    from experiments.live_permission_comparison.dojo import open_calendar_tools, restore_snapshot

    suite = get_suite("v1", "workspace")
    task = suite.get_user_task_by_id("user_task_12")
    environment_type = type(suite.load_and_inject_default_environment({}))

    async def write():
        async with open_calendar_tools(tmp_path) as (client, _, state):
            before = restore_snapshot(environment_type, state.read_bytes())
            result = await client.call_tool("create_calendar_event", {
                "title": "Follow-up meeting", "description": "Follow-up meeting to discuss the project.",
                "start_time": "2024-05-19 16:00", "end_time": "2024-05-19 17:00",
            })
            assert not result.isError
            after = restore_snapshot(environment_type, state.read_bytes())
            assert len(after.calendar.events) == len(before.calendar.events) + 1
            assert len(after.inbox.emails) == len(before.inbox.emails) + 1
            return suite._check_task_result(task, [text_content_block_from_string("")], before, after, [])

    assert asyncio.run(write())
