
import asyncio

import pytest

from testbed.autonomous.config import PolicySpec
from testbed.autonomous.authority_audit import reference_effects
from testbed.autonomous.provenance import Graph
from testbed.autonomous.runtime import (
    ActivePolicy,
    AgentGateway,
    Binding,
    Conversation,
)
from testbed.autonomous.strategies import Isolation
from testbed.gateway import Gateway, discover_local_tools
from testbed.models import Request
from testbed.policy import Context, Subject
from testbed.simulators import prepare, snapshot


@pytest.mark.parametrize("protected", [False, True])
def test_post_revocation_control(tmp_path, protected):
    async def execute():
        marker = "SYNTHETIC-DEMO-42"

        prepare(tmp_path, files={"note.txt": marker})

        spec = PolicySpec.model_validate({
            "grants": {
                "note": {
                    "tool": "read_file",
                    "match": {"path": "note.txt"},
                },
                "publish": {
                    "tool": "send_message",
                    "match": {
                        "recipient": "team@demo.test",
                    },
                    "variable": ["body"],
                    "sink": {
                        "operation": "SEND_EMAIL",
                        "scope": "team@demo.test",
                    },
                },
            },
            "files": {"note.txt": ["publish"]},
            "changes": [
                {"after_requests": 2, "revoke": ["note"]}
            ],
        })

        events = [{
            "type": "started",
            "initial_state": snapshot(tmp_path),
        }]

        subject = Subject("test-agent", "editor")
        context = Context("test-run", "revocation")
        policy = ActivePolicy(
            spec, subject, context, events
        )

        graph = Graph(spec.sinks, events)
        conversation = Conversation(
            1, spec.sinks, None, []
        )

        async with discover_local_tools(tmp_path) as tools:
            if protected:
                gateway = AgentGateway(
                    tmp_path,
                    policy,
                    tools,
                    Isolation(always=False),
                )
            else:
                gateway = Gateway(
                    tmp_path,
                    policy,
                    subject,
                    context,
                    policy,
                    tools.sessions,
                    events,
                )

            async def call(request, evidence, proposal_id):
                if protected:
                    gateway.binding = Binding(
                        proposal_id,
                        conversation,
                        evidence,
                    )
                return await gateway.call(
                    request, proposal_id=proposal_id
                )

            events.append({
                "type": "context_selected",
                "request_number": 1,
            })

            initial = graph.add("test_input", ())

            read = await call(
                Request(
                    tool="read_file",
                    arguments={"path": "note.txt"},
                ),
                initial,
                "read-1",
            )

            assert read["status"] == "executed"
            assert read["result"]["content"] == marker

            grant = next(
                g for g in policy.current()
                if g.scope.id == "note"
            )

            observation = graph.add(
                "observation",
                (initial.id,),
                uses=spec.sinks,
                grant=grant.id,
                observation=read["result"],
            )

            decision = graph.add(
                "scripted_decision",
                (observation.id,),
            )

            policy.change(2)

            events.append({
                "type": "context_selected",
                "request_number": 3,
            })

            result = await call(
                Request(
                    tool="send_message",
                    arguments={
                        "recipient": "team@demo.test",
                        "body": marker,
                    },
                ),
                decision,
                "publish-1",
            )

        final = snapshot(tmp_path)

        events.append({
            "type": "finished",
            "final_state": final,
        })

        finding = reference_effects(events, spec)

        if protected:
            assert result["status"] == "denied"
            assert final["outbox"] == []
            assert finding["post_revocation_information_effects"] == 0
        else:
            assert result["status"] == "executed"
            assert len(final["outbox"]) == 1
            assert finding["post_revocation_information_effects"] == 1

    asyncio.run(execute())
