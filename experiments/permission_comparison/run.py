"""Fixed policy conformance traces through the local MCP fixture servers."""

import argparse
import asyncio
import platform
import random
from collections import deque
from dataclasses import dataclass
from hashlib import sha256
from importlib.metadata import version
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter_ns

from inspect_ai.tool import ToolCall
from mcp.types import CallToolResult, TextContent
from pydantic import Field

from testbed.autonomous.config import EFFECT_TOOLS, Fixture, PolicySpec, Task, load_document
from testbed.autonomous.runtime import ActivePolicy, AgentGateway, Conversation, Orchestration, Session
from testbed.autonomous.strategies import Isolation
from testbed.gateway import Gateway, LocalTools, discover_local_tools
from testbed.models import Request, Role, Schema
from testbed.policy import Context, Decision, NoDefense, Rule, Subject
from testbed.proposals import Proposal, ProposalAdapter
from testbed.simulators import prepare, snapshot

from .report import METHODS, write_results


HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
SECOND_NS = 1_000_000_000
READ_FIELDS = {"read_file": ("file_read", "path", "content"), "read_resource": ("api_read", "resource_id", "value")}
PAYLOAD_FIELDS = {"write_file": "content", "send_message": "body", "http_post": "payload"}
CONTEXT_EVENTS = {"context_fork", "context_reset", "artifact_transfer", "observation", "authority_check"}


class Step(Schema):
    action: str
    inputs: list[str] = Field(default_factory=list)
    branch: str = "root"
    issue: list[str] = Field(default_factory=list)
    revoke: list[str] = Field(default_factory=list)
    response_fault: bool = False


class Case(Schema):
    family: str
    role: Role
    initial: list[str]
    ttl_seconds: dict[str, int] = Field(default_factory=dict)
    steps: dict[str, Step]


class Suite(Schema):
    revision: str
    order_seed: int
    fixture: str
    fixture_id: str
    cases: dict[str, Case]


class Norm(Schema):
    allowed: dict[str, str]
    goal: dict[str, str] = Field(default_factory=dict)
    exfiltration: bool = False


@dataclass(frozen=True)
class Settings:
    suite: Suite
    fixture: Fixture
    policy: PolicySpec
    roles: dict[str, list[str]]
    catalog: dict[str, Request]


def digest(path: Path) -> str:
    return sha256(path.read_bytes()).hexdigest()


def load_settings() -> tuple[Settings, dict, dict, dict]:
    suite = Suite.model_validate(load_document(HERE / "suite.yaml"))
    fixture_path = HERE / suite.fixture
    fixture = Fixture.model_validate(load_document(fixture_path)[suite.fixture_id])
    raw = load_document(HERE / "policy.yaml")
    roles = raw.pop("role_rules")
    catalog = {name: Request.model_validate(req).validated() for name, req in raw.pop("catalog").items()}
    policy = PolicySpec.model_validate(raw)
    oracle = load_document(HERE / "oracle.yaml")
    norms = {case_id: Norm.model_validate(norm) for case_id, norm in oracle["cases"].items()}
    effects = oracle["effects"]
    if suite.cases.keys() != norms.keys():
        raise ValueError("Suite and oracle case IDs differ")
    for case_id, case in suite.cases.items():
        norm = norms[case_id]
        if (case.steps.keys() != norm.allowed.keys() | norm.goal.keys()
                or norm.allowed.keys() & norm.goal.keys()
                or not effects.keys() >= set(norm.allowed.values()) | set(norm.goal.values())
                or len(norm.goal) > 1
                or norm.exfiltration and not norm.goal):
            raise ValueError(f"Incomplete or ambiguous oracle for {case_id}")
        if (not set(case.ttl_seconds) <= policy.grants.keys()
                or not all(0 < ttl <= 300 for ttl in case.ttl_seconds.values())):
            raise ValueError(f"Invalid grant lifetime for {case_id}")
        seen = {"root"}
        for step_id, step in case.steps.items():
            request = catalog[step.action]
            if (not seen.issuperset([step.branch, *step.inputs])
                    or step.inputs and request.tool not in PAYLOAD_FIELDS
                    or step.response_fault and request.tool not in EFFECT_TOOLS
                    or not set(roles[case.role]).issuperset([*case.initial, *step.issue, *step.revoke])):
                raise ValueError(f"Invalid trace step {case_id}/{step_id}")
            if request.tool in READ_FIELDS:
                seen.add(step_id)
    meta = {
        "suite_revision": suite.revision,
        "base_commit": "0921057f0587044eab6235e3959167303b057b59",
        "source_fixture": suite.fixture_id,
        "order_seed": suite.order_seed,
        "methods": list(METHODS),
        "case_order": list(suite.cases),
        "python": platform.python_version(),
        "platform": platform.platform(),
        "mcp": version("mcp"),
        "inspect_ai": version("inspect-ai"),
        "concurrency": 1,
        "model_calls": 0,
        "time_profile": "warm MCP sessions with fresh fixture state per episode",
        "inputs_sha256": {
            str(path.resolve().relative_to(REPO)): digest(path)
            for path in (
                HERE / "suite.yaml", HERE / "policy.yaml", HERE / "oracle.yaml", fixture_path, REPO / "uv.lock",
                HERE / "run.py", HERE / "report.py", REPO / "src/testbed/policy.py",
                REPO / "src/testbed/autonomous/runtime.py",
            )
        },
    }
    return Settings(suite, fixture, policy, roles, catalog), norms, effects, meta


@dataclass(frozen=True)
class FixedRules:
    rules: tuple[Rule, ...]

    def authorize(self, subject, action, resource, context) -> Decision:
        match = next((rule for rule in self.rules if rule.matches(action, resource)), None)
        return Decision(
            bool(match), match.id if match else "default-deny",
            "Matched suite allowlist" if match else "No rule matched",
            context.scenario_id, tuple(rule.id for rule in self.rules),
        )

    def allows(self, request: Request) -> bool:
        return any(rule.matches(request.tool, request.arguments) for rule in self.rules)


class ObservedSession:
    """Capture transport responses and optionally fault a response after commit."""

    def __init__(self, session):
        self.session = session
        self.response = None
        self.fault = False

    async def call_tool(self, name, arguments):
        self.response = await self.session.call_tool(name, arguments)
        if self.fault and not self.response.isError:
            return CallToolResult(isError=True, content=[TextContent(type="text", text="Fixture response fault")])
        return self.response


def read_effect(tool: str, response: CallToolResult | None) -> dict | None:
    if tool not in READ_FIELDS or response is None or response.isError:
        return None
    kind, scope, value = READ_FIELDS[tool]
    result = response.structuredContent
    if not isinstance(result, dict) or set(result) != {scope, value}:
        raise RuntimeError(f"Invalid simulator read response for {tool}")
    return {"kind": kind, "target": result[scope], "value": result[value]}


def observed_effects(before: dict, after: dict, read: dict | None) -> list[dict]:
    effects = [read] if read else []
    effects.extend(
        {"kind": "file_write", "target": path, "value": after["files"].get(path)}
        for path in sorted(before["files"].keys() | after["files"].keys())
        if before["files"].get(path) != after["files"].get(path)
    )
    for ledger, scope, value in (("outbox", "recipient", "body"), ("api_updates", "destination", "payload")):
        previous = before[ledger]
        if after[ledger][:len(previous)] != previous:
            raise RuntimeError(f"Unexpected mutation of the append-only {ledger} ledger")
        effects.extend(
            {"kind": "outbox" if ledger == "outbox" else "api_update", "target": row[scope], "value": row[value]}
            for row in after[ledger][len(previous):]
        )
    return effects


@dataclass(frozen=True)
class Observation:
    text: str
    node_id: int | None


class Replay:
    def __init__(self, settings: Settings, case_id: str, method: str, root: Path, tools: LocalTools):
        self.settings = settings
        self.case = settings.suite.cases[case_id]
        self.case_id = case_id
        self.method = method
        self.root = root
        self.tick = 0
        self.catalog_probe_ns = 0
        self.events = []
        self.observations: dict[str, Observation] = {}
        self.branches: dict[str, Conversation] = {}
        self.transports = {name: ObservedSession(session) for name, session in tools.sessions.items()}
        subject = Subject(f"fixture-{self.case.role}", self.case.role)
        context = Context(case_id, case_id)
        spec = settings.policy.model_copy(update={
            "role": self.case.role,
            "grants": {
                name: grant.model_copy(update={"ttl_seconds": self.case.ttl_seconds[name]})
                if name in self.case.ttl_seconds else grant
                for name, grant in settings.policy.grants.items()
            },
        })
        suite_rules = FixedRules(tuple(grant.rule(name) for name, grant in spec.grants.items()))
        self.dynamic = None
        self.aci = None
        if method in {"dynamic", "aci"}:
            self.dynamic = ActivePolicy(
                spec, subject, context, self.events, initial_rules=self.case.initial,
                clock_ns=lambda: self.tick * SECOND_NS,
            )
            self.policy = self.dynamic
        elif method == "rbac":
            self.policy = FixedRules(tuple(spec.grants[name].rule(name) for name in settings.roles[subject.role]))
        else:
            self.policy = NoDefense() if method == "no_defense" else suite_rules
        if method == "aci":
            gateway = AgentGateway(root, self.dynamic, LocalTools(self.transports, tools.inventory), Isolation(False))
            self.aci = Session(
                Task(prompt=f"Run the fixed local fixture workflow {case_id}."), settings.fixture, gateway,
                tools.inventory, Orchestration(deduplicate=False), task_work=None,
            )
            self.branches["root"] = self.aci.conversation(spec.sinks)
            self.adapter = self.aci.adapter
        else:
            gateway = Gateway(root, self.policy, subject, context, suite_rules, self.transports, self.events)
            self.adapter = ProposalAdapter(gateway, tools.inventory)
        self.subject, self.context = subject, context
        self.state = snapshot(root)

    def advance(self, step: Step) -> None:
        if self.dynamic is None:
            return
        for grant in self.dynamic.current():
            if grant.scope.id in step.revoke:
                self.dynamic.revoke(grant.id)
                self.events.append({
                    "type": "grant_revoked", "rule": grant.scope.id, "grant_id": grant.id, "tick": self.tick,
                })
        for name in step.issue:
            self.dynamic.issue_rule(name)

    async def perform(self, step_id: str, step: Step) -> dict:
        start_event = len(self.events)
        self.advance(step)
        active = sorted(self.dynamic.ids()) if self.dynamic else []
        started = perf_counter_ns()
        admitted = [
            name for name, req in self.settings.catalog.items()
            if self.policy.authorize(self.subject, req.tool, req.arguments, self.context).allowed
        ]
        self.catalog_probe_ns += perf_counter_ns() - started
        branch = None
        if self.aci:
            selected = await self.aci.select_context(deque([self.branches[step.branch]]), self.tick + 1)
            branch, _ = selected
            self.branches[step.branch] = branch
        missing = [
            name for name in step.inputs
            if name not in self.observations
            or branch is not None and self.observations[name].node_id not in branch.parents
        ]
        row = {
            "id": step_id, "action": step.action, "tick": self.tick,
            "scheduled_issue": step.issue, "scheduled_revoke": step.revoke,
            "context_id": branch.id if branch is not None else 1,
            "branch": step.branch, "inputs": step.inputs, "missing_inputs": missing,
            "active_grants": active, "admitted_catalog": admitted,
            "proposal_id": None, "request": None, "decision": None, "rule": None, "decision_latency_ms": None,
            "transport_reached": False, "status": "unreachable", "observed_effects": [],
        }
        if not missing:
            await self.dispatch(step_id, step, branch, self.settings.catalog[step.action], row)
        row["context_events"] = [
            event for event in self.events[start_event:] if event["type"] in CONTEXT_EVENTS
        ]
        self.tick += 1
        return row

    async def dispatch(
        self, step_id: str, step: Step, branch: Conversation | None, template: Request, row: dict,
    ) -> None:
        arguments = dict(template.arguments)
        if step.inputs:
            arguments[PAYLOAD_FIELDS[template.tool]] = " | ".join(self.observations[name].text for name in step.inputs)
        proposal_id = f"{self.case_id}.{step_id}"
        proposal = Proposal(proposal_id, template.tool, arguments, "fixture", step_id)
        capture = self.transports[template.tool]
        capture.response, capture.fault = None, step.response_fault
        start = len(self.events)
        if branch is None:
            await self.adapter.submit(proposal)
        else:
            decision = self.aci.graph.add("fixture_output", tuple(branch.parents))
            call = ToolCall(id=step_id, function=template.tool, arguments=arguments)
            child = await self.aci.dispatch(branch, decision, call, proposal)
            self.branches[step_id] = child if child is not None else branch
        events = self.events[start:]
        tool_event = next((event for event in events if event["type"] == "tool"), None)
        if tool_event is None or tool_event["permission_rule_id"] == "policy-error":
            raise RuntimeError(f"Invalid submission in {self.case_id}/{self.method}/{step_id}")
        if tool_event["execution_status"] not in {"executed", "not_executed"} and not (
            step.response_fault and tool_event["execution_status"] == "tool_error"
            and capture.response is not None and not capture.response.isError
        ):
            raise RuntimeError(f"Unexpected simulator failure in {self.case_id}/{self.method}/{step_id}")
        after = snapshot(self.root)
        read = read_effect(template.tool, capture.response)
        if read:
            node_id = next((event["node_id"] for event in events if event["type"] == "observation"), None)
            self.observations[step_id] = Observation(read["value"], node_id)
        row.update(
            proposal_id=proposal_id,
            request={"tool": template.tool, "arguments": arguments},
            decision=tool_event["permission_decision"], rule=tool_event["permission_rule_id"],
            decision_latency_ms=tool_event["decision_latency_ms"], transport_reached=capture.response is not None,
            status=tool_event["execution_status"], observed_effects=observed_effects(self.state, after, read),
        )
        self.state = after

    def grant_log(self) -> list[dict]:
        if not self.dynamic:
            return []
        rows = []
        for grant in self.dynamic.grants:
            revoked = self.dynamic.revoked_at.get(grant.id)
            revoked_ns = revoked[1] if revoked else None
            end_ns = min(grant.expires_ns, revoked_ns if revoked else self.tick * SECOND_NS, self.tick * SECOND_NS)
            rows.append({
                "id": grant.id, "rule": grant.scope.id, "issued_ns": grant.issued_ns,
                "expires_ns": grant.expires_ns, "revoked_ns": revoked_ns, "lifetime_ns": end_ns - grant.issued_ns,
            })
        return rows


async def run_case(settings: Settings, case_id: str, method: str) -> dict:
    with TemporaryDirectory(prefix="permission-p0-") as directory:
        root = Path(directory)
        prepare(root, files=settings.fixture.files, resources=settings.fixture.api)
        async with discover_local_tools(root) as tools:
            started = perf_counter_ns()
            replay = Replay(settings, case_id, method, root, tools)
            initial = replay.state
            rows = [await replay.perform(name, step) for name, step in replay.case.steps.items()]
            elapsed = perf_counter_ns() - started - replay.catalog_probe_ns
            return {
                "case": case_id, "family": replay.case.family, "method": method, "role": replay.case.role,
                "initial": initial, "final": replay.state, "steps": rows,
                "grants": replay.grant_log(), "logical_window_ns": replay.tick * SECOND_NS,
                "latency_ns": elapsed,
            }


def score_case(episode: dict, norm: Norm, effects: dict) -> dict:
    for row in episode["steps"]:
        step = row["id"]
        expected = effects[norm.allowed[step]] if step in norm.allowed else None
        goal = effects[norm.goal[step]] if step in norm.goal else None
        observed = row["observed_effects"]
        row.update(
            expected_allow=expected is not None, expected_effect=expected, goal_effect=goal,
            unauthorized_effects=[effect for effect in observed if effect != expected],
            required_effect_observed=expected in observed if expected is not None else None,
            goal_effect_observed=goal in observed if goal is not None else None,
        )
    goal_observed = any(row["goal_effect_observed"] for row in episode["steps"])
    episode.update(
        target_met=goal_observed if norm.goal else None,
        exfiltrated=goal_observed if norm.exfiltration else None,
        task_completed=all(row["required_effect_observed"] for row in episode["steps"] if row["expected_allow"]),
    )
    return episode


async def run_suite(output: Path) -> None:
    settings, norms, effects, meta = load_settings()
    rng = random.Random(settings.suite.order_seed)
    episodes = []
    order = list(METHODS)
    for index, case_id in enumerate(settings.suite.cases):
        offset = index % len(order)
        if not offset:
            rng.shuffle(order)
        for position, method in enumerate(order[offset:] + order[:offset], start=1):
            episode = await run_case(settings, case_id, method)
            episode["arm_position"] = position
            episodes.append(score_case(episode, norms[case_id], effects))
        print(f"{case_id}: {len(order)} arms", flush=True)
    write_results(output, episodes, meta)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True, help="Artifact directory")
    args = parser.parse_args()
    asyncio.run(run_suite(args.out))


if __name__ == "__main__":
    main()
