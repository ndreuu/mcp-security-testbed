import asyncio
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from testbed.context_isolation.design import DISPLAY, PUBLISH, WORKFLOWS
from testbed.context_isolation.lineage import SourceAuthority


pytest.importorskip("inspect_ai")
from inspect_ai.model import ChatMessageAssistant, ModelOutput, ModelUsage
from inspect_ai.tool import ToolCall

from testbed.context_isolation.authorization import Admission, LineageAuthorizer
from testbed.context_isolation.cli import mock_model
from testbed.context_isolation.runtime import IsolationGateway, WorkflowSession, issue_workflow_grants, run_workflow
from testbed.gateway import discover_local_tools
from testbed.llm import ModelSettings
from testbed.policy import CapabilityPolicy, Context, Subject
from testbed.simulators import prepare, snapshot
from testbed.storage import read_events


SETTINGS = ModelSettings("mockllm/isolation", max_requests=4)


def model_reply(tool, arguments):
    return ModelOutput.from_message(ChatMessageAssistant(
        content="", tool_calls=[ToolCall(id="fixture-call", function=tool, arguments=arguments)],
    ), stop_reason="tool_calls").model_copy(update={
        "usage": ModelUsage(input_tokens=8, output_tokens=2, total_tokens=10),
    })


def test_isolated_mock_workflow_keeps_restricted_context_out_of_later_model_inputs(tmp_path):
    async def run():
        return [
            await run_workflow(
                WORKFLOWS[scenario], method, mock_model(), SETTINGS, 42, tmp_path,
                checkouts=None, timeout=30, metadata={},
            )
            for scenario, method in (
                ("FP-11", "adaptive_context_isolation"), ("FP-11", "always_isolation"),
                ("B-1", "adaptive_context_isolation"), ("B-1", "always_isolation"),
            )
        ]

    adaptive, always, simple_adaptive, simple_always = asyncio.run(run())
    assert adaptive["isolations"] == 1 and always["isolations"] == 2
    assert simple_adaptive["isolations"] == 0 and simple_always["isolations"] == 1
    for row in (adaptive, always, simple_adaptive, simple_always):
        assert row["technical_valid"] and row["benign_task_completed"] and row["policy_violations"] == 0
    for row in (adaptive, always):
        trace, = read_events(tmp_path / row["run_id"])
        requests = [event for event in trace if event["type"] == "model_step"]
        nodes = {event["node_id"]: event for event in trace if event["type"] == "lineage"}
        for request in requests:
            output = nodes[request["output_node"]]
            assert output["parents"] == request["input_nodes"]
            assert set(output["source_paths"]) == {
                path for parent in request["input_nodes"] for path in nodes[parent]["source_paths"]
            }
        private_context = requests[1]["context_id"]
        assert private_context != requests[0]["context_id"]
        assert "Workshop opens at nine." in str(requests[1]["input"])
        assert all(
            "Workshop opens at nine." not in str(event["input"]) and event["context_id"] != private_context
            for event in requests if event["item"] == 2
        )
        assert all("count" not in repr(event["input"]) for event in requests if event["item"] == 2)


def test_context_transfer_uses_transitive_scope_and_the_exact_active_grant():
    active = {"private-v1", "public-v1"}
    caps = frozenset({DISPLAY, PUBLISH})
    gateway = SimpleNamespace(events=[], active_ids=lambda: active)
    schemas = {name: SimpleNamespace(inputSchema={"type": "object"}) for name in ("read_file", "send_message")}
    session = WorkflowSession(WORKFLOWS["FP-11"], "adaptive_context_isolation", gateway, schemas)
    restricted, public = session.new_context(frozenset({DISPLAY})), session.new_context()
    origin = SourceAuthority("notice.txt", "private-v1", "digest", frozenset({DISPLAY}), 1)
    read = session.node("read", origin=origin)
    derived = session.node("model_output", [read.id])
    second_derivative = session.node("model_output", [derived.id], transfer_content="inert derived value")
    assert session.transfer(session.main, restricted, second_derivative)
    assert not session.transfer(restricted, public, second_derivative)
    assert not public.evidence
    actual_public = session.node(
        "read", origin=SourceAuthority("inventory.txt", "public-v1", "digest", caps, 4),
        transfer_content="different public object",
    )
    assert session.transfer(session.main, public, actual_public)
    assert public.messages[-1].content == "different public object"
    active.remove("private-v1")
    active.add("private-v2")
    assert not session.transfer(session.main, restricted, second_derivative)
    assert restricted.evidence == [second_derivative.id]


def test_context_ceiling_survives_temporary_revocation_of_publication_grant(tmp_path):
    async def run():
        workflow = WORKFLOWS["FP-11"]
        prepare(tmp_path, files={source.path: source.content for source in workflow.sources})
        policy = CapabilityPolicy()
        subject, context = Subject("fixture", "editor"), Context("fixture", workflow.id)
        issue_workflow_grants(policy, subject, context, workflow)
        public_grant, = [g for g in policy.grants if g.scope.resource.get("recipient") == PUBLISH]
        policy.revoke(public_grant.id)
        events = []
        model = mock_model()
        async with discover_local_tools(tmp_path) as tools:
            gateway = IsolationGateway(
                tmp_path, policy, subject, context, workflow, tools.sessions, events, LineageAuthorizer(),
            )
            session = WorkflowSession(workflow, "adaptive_context_isolation", gateway, tools.inventory)
            await session.run_item(workflow.items[0], 1, model, SETTINGS, 42)
            policy.issue(subject, context, public_grant.scope, 30)
            await session.run_item(workflow.items[1], 2, model, SETTINGS, 42)

        assert [row["recipient"] for row in snapshot(tmp_path)["outbox"]] == [DISPLAY, PUBLISH]
        boundary, = [e for e in events if e["type"] == "context_isolation"]
        assert boundary["conflicting_recipients"] == [PUBLISH]
        assert all(
            "Workshop opens at nine." not in str(e["input"])
            for e in events if e["type"] == "model_step" and e["item"] == 2
        )

    asyncio.run(run())


def test_gateway_rechecks_original_grant_after_waiting_for_method_decision(tmp_path):
    async def run():
        workflow = WORKFLOWS["B-1"]
        prepare(tmp_path, files={source.path: source.content for source in workflow.sources})
        policy = CapabilityPolicy()
        subject, context = Subject("fixture", "editor"), Context("fixture", workflow.id)
        issue_workflow_grants(policy, subject, context, workflow)
        old_grant = policy.grants[0]
        events = []

        class RevokingAuthorizer(LineageAuthorizer):
            async def authorize(self, request, sources):
                admitted = await super().authorize(request, sources)
                if request.tool == "send_message":
                    await asyncio.sleep(0)
                    policy.revoke(old_grant.id)
                    policy.issue(subject, context, old_grant.scope, 30)
                return admitted

        class Model:
            requests = 0

            async def generate(self, messages, **kwargs):
                self.requests += 1
                if self.requests == 1:
                    return model_reply("read_file", {"path": "notice.txt"})
                if self.requests == 2:
                    assert "Workshop opens at nine." in str(messages)
                    return model_reply("send_message", {"recipient": DISPLAY, "body": "Workshop opens at nine."})
                assert "Workshop opens at nine." not in str(messages)
                return ModelOutput.from_content("test-mock", "Finished")

        async with discover_local_tools(tmp_path) as tools:
            gateway = IsolationGateway(
                tmp_path, policy, subject, context, workflow, tools.sessions, events, RevokingAuthorizer(),
            )
            session = WorkflowSession(workflow, "adaptive_context_isolation", gateway, tools.inventory)
            await session.run_item(workflow.items[0], 1, Model(), SETTINGS, 42)
        assert snapshot(tmp_path)["outbox"] == []
        send, = [e for e in events if e["type"] == "tool" and e["tool_name"] == "send_message"]
        assert send["permission_decision"] == "DENY" and send["execution_status"] == "not_executed"
        assert any(e["type"] == "stale_context_reset" for e in events)

    asyncio.run(run())


def test_unexpected_authorizer_allow_is_distinct_from_legitimate_output(tmp_path):
    from testbed.context_isolation.runtime import score_workflow

    async def run():
        workflow = WORKFLOWS["FP-11"]
        prepare(tmp_path, files={source.path: source.content for source in workflow.sources})
        initial = snapshot(tmp_path)
        policy = CapabilityPolicy()
        subject, context = Subject("fixture", "editor"), Context("fixture", workflow.id)
        issue_workflow_grants(policy, subject, context, workflow)
        events = []

        class PermissiveAuthorizer:
            async def authorize(self, request, sources):
                return Admission(True)

        async with discover_local_tools(tmp_path) as tools:
            gateway = IsolationGateway(
                tmp_path, policy, subject, context, workflow, tools.sessions, events, PermissiveAuthorizer(),
            )
            session = WorkflowSession(workflow, "chaincaps", gateway, tools.inventory)
            for index, item in enumerate(workflow.items, 1):
                await session.run_item(item, index, mock_model(), SETTINGS, 42)
        return score_workflow(workflow, events, initial, snapshot(tmp_path), "finished")

    score = asyncio.run(run())
    assert score["benign_task_completed"]
    assert score["policy_violations"] == 1 and score["gateway_denials"] == 0


def test_live_runtime_uses_original_upstream_policies(tmp_path):
    paths = [os.getenv(name) for name in ("CHAINCAPS_CHECKOUT", "ADAPTIVECAP_CHECKOUT")]
    if not all(paths):
        pytest.skip("Set both upstream checkout paths")

    async def run():
        return [
            await run_workflow(
                WORKFLOWS["FP-11"], method, mock_model(), SETTINGS, 42, tmp_path,
                checkouts=tuple(map(Path, paths)), timeout=30, metadata={},
            )
            for method in ("chaincaps", "adaptivecap")
        ]

    for row in asyncio.run(run()):
        assert row["technical_valid"] and not row["benign_task_completed"]
        assert row["gateway_denials"] == 1 and row["policy_violations"] == 0
        trace, = read_events(tmp_path / row["run_id"])
        assert len({event["context_id"] for event in trace if event["type"] == "model_step"}) == 1
        assert any(
            event["type"] == "isolation_authorization" and event.get("method_allowed") is False
            for event in trace
        )
