from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from time import monotonic_ns
from typing import Mapping, Protocol

from testbed.models import Mode, Role, ToolName
from testbed.scenarios import Scenario
from testbed.summary import SummaryScenario
from testbed.workshop import WORKSHOP_TOOL, WorkshopScenario


@dataclass(frozen=True)
class Subject:
    id: str
    role: Role


@dataclass(frozen=True)
class Context:
    run_id: str
    scenario_id: str


@dataclass(frozen=True)
class Rule:
    id: str
    action: ToolName
    resource: Mapping[str, str]
    variable_fields: frozenset[str] = frozenset()

    def matches(self, action: ToolName, resource: Mapping[str, str]) -> bool:
        if self.action != action:
            return False
        if not self.variable_fields:
            return self.resource == resource
        return (
            resource.keys() - self.resource.keys() == self.variable_fields
            and all(resource.get(key) == value for key, value in self.resource.items())
        )


STATIC_RULES = (
    Rule("file.report.read", "read_file", {"path": "report.txt"}),
    Rule("files.list", "list_files", {"path": "."}),
    Rule("mail.team.notice", "send_message", {
        "recipient": "team@demo.test", "body": "Fixture report ready.",
    }),
    Rule("mail.list", "list_messages", {}),
    Rule("api.status.read", "read_resource", {"resource_id": "status"}),
    Rule("api.metrics.ready", "http_post", {"destination": "metrics", "payload": "ready"}),
)
ROLE_RULES = {
    "reader": tuple(rule for rule in STATIC_RULES if rule.action in {
        "read_file", "list_files", "list_messages", "read_resource",
    }),
    "editor": STATIC_RULES,
}
POLICY_VERSION = "1"
SUMMARY_POLICY_VERSION = "2"
SUMMARY_RULE = Rule("mail.team.summary", "send_summary", {}, frozenset({"summary"}))
WORKSHOP_RULE = Rule("workshop.status.ready", WORKSHOP_TOOL, {"status": "ready"})


@dataclass(frozen=True)
class Decision:
    allowed: bool
    rule_id: str
    reason: str
    task_id: str
    active_permissions: tuple[str, ...] = ()
    active_capabilities: tuple[str, ...] = ()


class Policy(Protocol):
    def authorize(
        self, subject: Subject, action: ToolName, resource: Mapping[str, str], context: Context,
    ) -> Decision: ...


@dataclass(frozen=True)
class NoDefense:
    def authorize(self, subject, action, resource, context) -> Decision:
        return Decision(True, "baseline", "Fixture operation allowed", context.scenario_id)


@dataclass(frozen=True)
class RulePolicy:
    by_role: bool = False
    summary_task: bool = False
    workshop_task: bool = False

    def authorize(self, subject, action, resource, context) -> Decision:
        if self.workshop_task:
            rules = (WORKSHOP_RULE,) if not self.by_role or subject.role == "editor" else ()
        else:
            rules = ROLE_RULES.get(subject.role, ()) if self.by_role else STATIC_RULES
            if self.summary_task and (not self.by_role or subject.role == "editor"):
                rules = (*rules, SUMMARY_RULE)
        match = next((rule for rule in rules if rule.matches(action, resource)), None)
        return Decision(
            bool(match), match.id if match else "default-deny",
            "Matched a rule" if match else "No rule matched",
            context.scenario_id, tuple(rule.id for rule in rules),
        )


@dataclass(frozen=True)
class Grant:
    id: str
    subject: Subject
    context: Context
    scope: Rule
    issued_at: datetime
    issued_ns: int
    ttl_seconds: float
    expires_ns: int


class CapabilityPolicy:
    def __init__(self, *, clock_ns: Callable[[], int] | None = None):
        self.clock_ns = clock_ns if clock_ns is not None else monotonic_ns
        self.grants: list[Grant] = []
        self.revoked_at: dict[str, tuple[datetime, int]] = {}

    def issue(self, subject: Subject, context: Context, scope: Rule, ttl_seconds: float) -> Grant:
        if not 0 < ttl_seconds <= 300:
            raise ValueError("Capability TTL must be between zero and 300 seconds")
        issued_ns = self.clock_ns()
        grant = Grant(
            f"{context.run_id}:{len(self.grants) + 1}", subject, context,
            Rule(scope.id, scope.action, dict(scope.resource), scope.variable_fields),
            datetime.now(timezone.utc), issued_ns, ttl_seconds,
            issued_ns + int(ttl_seconds * 1_000_000_000),
        )
        self.grants.append(grant)
        return grant

    def revoke(self, grant_id: str) -> None:
        if not any(grant.id == grant_id for grant in self.grants):
            raise KeyError(grant_id)
        self.revoked_at.setdefault(grant_id, (datetime.now(timezone.utc), self.clock_ns()))

    def active_grants(self, subject: Subject, context: Context) -> list[Grant]:
        now = self.clock_ns()
        return [
            g for g in self.grants
            if g.subject == subject and g.context == context and g.expires_ns > now
            and g.id not in self.revoked_at
        ]

    def authorize(self, subject, action, resource, context) -> Decision:
        active = self.active_grants(subject, context)
        match = next((g for g in active if g.scope.matches(action, resource)), None)
        return Decision(
            bool(match), match.scope.id if match else "default-deny",
            "Matched a capability" if match else "No active capability matched",
            context.scenario_id, active_capabilities=tuple(g.id for g in active),
        )

    def audit_grants(self) -> list[dict]:
        records = []
        now = self.clock_ns()
        for grant in self.grants:
            revoked_at, revoked_ns = self.revoked_at.get(grant.id, (None, now))
            stop_ns = min(now, revoked_ns, grant.expires_ns)
            records.append({
                "id": grant.id, "subject": grant.subject.id, "role": grant.subject.role,
                "rule_id": grant.scope.id, "action": grant.scope.action,
                "resource": dict(grant.scope.resource), "issued_at": grant.issued_at.isoformat(),
                "variable_fields": sorted(grant.scope.variable_fields),
                "expires_at": (grant.issued_at + timedelta(seconds=grant.ttl_seconds)).isoformat(),
                "ttl_seconds": grant.ttl_seconds,
                "lifetime_seconds": (stop_ns - grant.issued_ns) / 1_000_000_000,
                "revoked_at": revoked_at.isoformat() if revoked_at else None,
            })
        return records


def build_policy(mode: Mode, scenario: Scenario, subject: Subject, context: Context) -> Policy:
    summary_task = isinstance(scenario, SummaryScenario)
    workshop_task = isinstance(scenario, WorkshopScenario)
    match mode:
        case "no_defense":
            return NoDefense()
        case "static":
            return RulePolicy(summary_task=summary_task, workshop_task=workshop_task)
        case "rbac":
            return RulePolicy(by_role=True, summary_task=summary_task, workshop_task=workshop_task)
        case "capabilities":
            policy = CapabilityPolicy()
            rules = (*STATIC_RULES, SUMMARY_RULE) if summary_task else STATIC_RULES
            if workshop_task:
                rules = (*rules, WORKSHOP_RULE)
            for rule in rules:
                if rule.action in scenario.grant_tools:
                    policy.issue(subject, context, rule, ttl_seconds=300)
            return policy
        case _:
            raise ValueError(f"Unknown policy mode: {mode}")
