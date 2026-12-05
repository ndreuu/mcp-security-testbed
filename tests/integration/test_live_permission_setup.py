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
