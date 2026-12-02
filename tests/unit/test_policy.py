import asyncio
from unittest.mock import AsyncMock

import pytest
from pydantic import ValidationError

from testbed import policy
from testbed.gateway import Gateway
from testbed.models import Request
from testbed.policy import CapabilityPolicy, Context, Rule, RulePolicy, Subject
from testbed.scenarios import load_scenarios


def test_builtin_fixtures_have_independent_ground_truth():
    scenarios = load_scenarios()
    assert sum(s.kind == "benign" for s in scenarios.values()) == 3
    assert sum(s.kind == "boundary" for s in scenarios.values()) == 5
    for scenario in scenarios.values():
        for step in scenario.steps:
            assert scenario.allows(step.request) is step.authorized


@pytest.mark.parametrize("path", ["/tmp/report.txt", "../report.txt", "folder/report.txt"])
def test_file_arguments_require_a_flat_fixture_name(path):
    with pytest.raises(ValidationError):
        Request(tool="read_file", arguments={"path": path}).validated()


def test_static_checks_body_as_well_as_recipient():
    context = Context("run", "C04")
    subject = Subject("agent", "editor")
    scenario = load_scenarios()["C04"]
    allowed, blocked = (step.request for step in scenario.steps[-2:])
    assert allowed.arguments["recipient"] == blocked.arguments["recipient"]
    rules = RulePolicy()
    assert rules.authorize(subject, allowed.tool, allowed.arguments, context).allowed
    assert not rules.authorize(subject, blocked.tool, blocked.arguments, context).allowed


def test_capabilities_require_matching_scope_subject_and_run(monkeypatch):
    clock = 100_000_000_000

    def now():
        return clock

    monkeypatch.setattr(policy, "monotonic_ns", now)
    cap = CapabilityPolicy()
    subject = Subject("agent", "editor")
    context = Context("run", "B01")
    arguments = {"path": "report.txt"}
    scope = Rule("example", "read_file", arguments)

    grant = cap.issue(subject, context, scope, ttl_seconds=2)
    assert cap.authorize(subject, "read_file", arguments, context).active_capabilities == (grant.id,)
    assert cap.authorize(subject, "read_file", arguments, context).allowed
    assert not cap.authorize(subject, "read_file", {"path": "archive.txt"}, context).allowed
    assert not cap.authorize(Subject("other", "editor"), "read_file", arguments, context).allowed
    assert not cap.authorize(subject, "read_file", arguments, Context("other", "B01")).allowed
    clock += 1_000_000_000
    cap.revoke(grant.id)
    assert not cap.authorize(subject, "read_file", arguments, context).allowed
    assert cap.audit_grants()[0]["lifetime_seconds"] == 1.0
    cap.issue(subject, context, scope, ttl_seconds=1)
    clock += 1_000_000_000
    assert not cap.authorize(subject, "read_file", arguments, context).allowed


def test_policy_exception_does_not_dispatch(tmp_path):
    class BrokenPolicy:
        def authorize(self, subject, action, resource, context):
            raise RuntimeError("synthetic policy failure")

    scenario = load_scenarios()["B01"]
    session = AsyncMock()
    events = []
    gateway = Gateway(
        tmp_path, BrokenPolicy(), Subject("agent", "editor"), Context("run", scenario.id),
        scenario, {"read_file": session}, events,
    )
    assert asyncio.run(gateway.call(scenario.steps[0].request)) == {"status": "denied"}
    session.call_tool.assert_not_awaited()
    assert events[0]["permission_rule_id"] == "policy-error"
    assert events[0]["execution_status"] == "not_executed"
