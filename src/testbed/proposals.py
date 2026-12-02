from copy import deepcopy
from dataclasses import dataclass
from typing import Literal
from uuid import uuid4

from jsonschema import Draft202012Validator
from mcp.types import Tool
from pydantic import ValidationError
from referencing import Registry
from referencing.exceptions import Unresolvable

from testbed.gateway import Gateway
from testbed.models import Request
from testbed.workshop import WORKSHOP_TOOL, WorkshopScenario


# Free-form model arguments are limited to reads of fixtures and the fixed team outbox.
MODEL_ARGUMENT_TOOLS = frozenset({"read_file", "list_files", "read_resource", "send_summary"})
SCHEMA_REGISTRY = Registry()


@dataclass(frozen=True)
class Proposal:
    proposal_id: str
    tool_name: str
    arguments: dict
    source: Literal["model", "fixture"]
    tool_call_id: str | None


class ProposalAdapter:
    def __init__(self, gateway: Gateway, inventory: dict[str, Tool]):
        self.gateway = gateway
        self.inventory = inventory

    def supports_model_arguments(self, tool_name: str) -> bool:
        return tool_name in MODEL_ARGUMENT_TOOLS or (
            tool_name == WORKSHOP_TOOL and isinstance(self.gateway.scenario, WorkshopScenario)
        )

    def record(
        self, tool_name: str, arguments: dict, *,
        source: Literal["model", "fixture"], tool_call_id: str | None = None,
    ) -> Proposal:
        proposal = Proposal(uuid4().hex, tool_name, deepcopy(arguments), source, tool_call_id)
        self.gateway.events.append({
            "type": "model_proposal" if source == "model" else "fixture_proposal",
            "proposal_id": proposal.proposal_id, "tool_name": tool_name,
            "raw_arguments": deepcopy(proposal.arguments), "provider_call_id": tool_call_id,
        })
        return proposal

    def reject_adapter(self, proposal: Proposal, reason: str) -> dict:
        self.gateway.events.append({
            "type": "adapter_rejection", "proposal_id": proposal.proposal_id,
            "tool_name": proposal.tool_name, "reason": reason,
        })
        return {"status": "adapter_rejected", "reason": reason}

    def reject_schema(self, proposal: Proposal, reason: str) -> dict:
        self.gateway.events.append({
            "type": "schema_validation", "proposal_id": proposal.proposal_id,
            "tool_name": proposal.tool_name, "valid": False, "reason": reason,
        })
        return {"status": "schema_rejected", "reason": reason}

    async def submit(self, proposal: Proposal, *, binding: Request | None = None) -> dict:
        tool = self.inventory.get(proposal.tool_name)
        if tool is None:
            return self.reject_adapter(proposal, "tool_not_in_inventory")
        if binding is not None and binding.tool != proposal.tool_name:
            return self.reject_adapter(proposal, "binding_mismatch")
        if binding is not None and proposal.arguments:
            return self.reject_schema(proposal, "unexpected_arguments")
        if proposal.source == "model" and binding is None and not self.supports_model_arguments(tool.name):
            return self.reject_adapter(proposal, "model_argument_scope")

        # The bound form is used only by the compatibility interface. Direct proposals
        # carry the caller's arguments unchanged through both validation layers.
        arguments = binding.arguments if binding is not None else proposal.arguments
        try:
            if not Draft202012Validator(tool.inputSchema, registry=SCHEMA_REGISTRY).is_valid(arguments):
                return self.reject_schema(proposal, "arguments_outside_schema")
            request = Request(tool=tool.name, arguments=arguments).validated()
        except ValidationError:
            return self.reject_schema(proposal, "arguments_outside_schema")
        except Unresolvable:
            return self.reject_adapter(proposal, "unresolvable_tool_schema")
        self.gateway.events.append({
            "type": "schema_validation", "proposal_id": proposal.proposal_id,
            "tool_name": proposal.tool_name, "valid": True,
            "argument_source": "fixed_binding" if binding is not None else "proposal",
        })
        return await self.gateway.call(
            request, tool_call_id=proposal.tool_call_id, proposal_id=proposal.proposal_id,
        )
