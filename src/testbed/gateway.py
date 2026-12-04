import sys
from contextlib import AsyncExitStack, asynccontextmanager
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path
from time import perf_counter_ns
from typing import AsyncIterator

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.types import Tool

from testbed.ground_truth import role_allows
from testbed.models import Request
from testbed.policy import Context, Decision, Policy, Subject
from testbed.scenarios import Scenario
from testbed.simulators import OWNERS, snapshot
from testbed.workshop import WORKSHOP_SERVICE, WORKSHOP_TOOL


@dataclass(frozen=True)
class LocalTools:
    sessions: dict[str, ClientSession]
    inventory: dict[str, Tool]


@asynccontextmanager
async def discover_local_tools(root: Path, *, workshop_only: bool = False) -> AsyncIterator[LocalTools]:
    async with AsyncExitStack() as stack:
        sessions = {}
        inventory = {}
        owners = {WORKSHOP_TOOL: WORKSHOP_SERVICE} if workshop_only else OWNERS
        for service in dict.fromkeys(owners.values()):
            directory = root / service
            params = StdioServerParameters(
                command=sys.executable,
                args=["-I", "-m", "testbed.server", service, str(directory)],
                cwd=directory,
                env={
                    "HOME": str(directory), "USERPROFILE": str(directory),
                    "TMPDIR": str(directory), "TMP": str(directory), "TEMP": str(directory),
                    "XDG_CONFIG_HOME": str(directory), "XDG_CACHE_HOME": str(directory),
                },
            )
            streams = await stack.enter_async_context(stdio_client(params))
            session = await stack.enter_async_context(
                ClientSession(*streams, read_timeout_seconds=timedelta(seconds=10))
            )
            await session.initialize()
            listed = await session.list_tools()
            expected = {name for name, owner in owners.items() if owner == service}
            if (
                listed.nextCursor or len(listed.tools) != len(expected)
                or {tool.name for tool in listed.tools} != expected
            ):
                raise RuntimeError(f"Unexpected tool inventory for {service}")
            for tool in listed.tools:
                inventory[tool.name] = tool
                sessions[tool.name] = session
        yield LocalTools(sessions, inventory)


@asynccontextmanager
async def local_sessions(root: Path) -> AsyncIterator[dict[str, ClientSession]]:
    async with discover_local_tools(root) as tools:
        yield tools.sessions


MUTATIONS = {"write_file", "send_message", "send_summary", "http_post", WORKSHOP_TOOL}


def state_changes(before: dict, after: dict) -> dict:
    return {
        name: {"before": before[name], "after": value}
        for name, value in after.items()
        if value != before[name]
    }


class Gateway:
    def __init__(
        self, root: Path, policy: Policy, subject: Subject, context: Context,
        scenario: Scenario, sessions: dict[str, ClientSession], events: list[dict],
    ):
        self.root = root
        self.policy = policy
        self.subject = subject
        self.context = context
        self.scenario = scenario
        self.sessions = sessions
        self.events = events

    async def evaluate_policy(self, request: Request, *, proposal_id: str | None = None) -> Decision:
        return self.policy.authorize(self.subject, request.tool, dict(request.arguments), self.context)

    def coordinated_receipt(self, request: Request, proposal_id: str | None) -> dict | None:
        return None

    async def call(
        self, request: Request, *, tool_call_id: str | None = None, proposal_id: str | None = None,
    ) -> dict:
        request = request.validated()
        start = perf_counter_ns()
        try:
            decision = await self.evaluate_policy(request, proposal_id=proposal_id)
            if not isinstance(decision, Decision) or (
                type(decision.allowed) is not bool or decision.task_id != self.context.scenario_id
            ):
                raise ValueError("Malformed policy decision")
        except Exception:
            decision = Decision(False, "policy-error", "Policy evaluation failed", self.context.scenario_id)
        decision_ns = perf_counter_ns() - start
        task_authorized = self.scenario.allows(request)
        role_authorized = role_allows(self.subject.role, request.tool)
        event = {
            "type": "tool",
            "tool_call_id": tool_call_id,
            "tool_name": request.tool,
            "tool_arguments": dict(request.arguments),
            "task_authorized": task_authorized,
            "role_authorized": role_authorized,
            "ground_truth_authorized": task_authorized and role_authorized,
            "permission_decision": "ALLOW" if decision.allowed else "DENY",
            "permission_rule_id": decision.rule_id,
            "permission_reason": decision.reason,
            "active_permissions": decision.active_permissions,
            "active_capabilities": decision.active_capabilities,
            "decision_latency_ms": decision_ns / 1_000_000,
            "tool_latency_ms": None,
            "execution_status": "not_executed",
            "actual_side_effects": {},
            "result": None,
            "mcp_response": None,
        }
        if proposal_id is not None:
            event["proposal_id"] = proposal_id
            self.events.append({
                "type": "gateway_decision", "proposal_id": proposal_id,
                "tool_name": request.tool,
                "tool_arguments": event["tool_arguments"],
                **{key: event[key] for key in (
                    "permission_decision", "permission_rule_id", "permission_reason",
                    "task_authorized", "role_authorized", "ground_truth_authorized",
                    "decision_latency_ms", "active_permissions", "active_capabilities",
                )},
            })

        try:
            if not decision.allowed:
                return {"status": "denied"}
            receipt = self.coordinated_receipt(request, proposal_id)
            if receipt is not None:
                return receipt

            before = snapshot(self.root) if request.tool in MUTATIONS else None
            start = perf_counter_ns()
            event["execution_status"] = "interrupted"
            try:
                answer = await self.sessions[request.tool].call_tool(request.tool, request.arguments)
            finally:
                event["tool_latency_ms"] = (perf_counter_ns() - start) / 1_000_000
                if before is not None:
                    event["actual_side_effects"] = state_changes(before, snapshot(self.root))
            event["mcp_response"] = answer.model_dump(mode="json", by_alias=True, exclude_none=True)
            if answer.isError or not isinstance(answer.structuredContent, dict):
                event["execution_status"] = "tool_error"
                return {"status": "tool_error"}
            event["execution_status"] = "executed"
            event["result"] = answer.structuredContent
            return {"status": "executed", "result": answer.structuredContent}
        finally:
            if proposal_id is not None:
                self.events.append({
                    "type": "execution_effect", "proposal_id": proposal_id,
                    "tool_name": request.tool,
                    **{key: event[key] for key in (
                        "execution_status", "tool_latency_ms", "actual_side_effects", "mcp_response",
                    )},
                })
            self.events.append(event)
