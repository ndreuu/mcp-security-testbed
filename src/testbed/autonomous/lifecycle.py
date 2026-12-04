"""Trusted effect obligations for opt-in revocation-aware context selection."""

from dataclasses import dataclass
from enum import StrEnum

from testbed.autonomous.config import PolicySpec


class Action(StrEnum):
    CONTINUE = "CONTINUE"
    RECOVER = "RECOVER"
    TERMINATE = "TERMINATE"


@dataclass(frozen=True)
class Obligation:
    rule: str
    commits: int = 1
    support_rules: frozenset[str] = frozenset()


class TaskWork:
    """Track effect commitments, not correctness of model-generated content."""

    def __init__(self, policy: PolicySpec, plan: tuple[Obligation, ...]):
        self.remaining = {obligation.rule: obligation.commits for obligation in plan}
        self.work_scopes = {obligation.rule: obligation.support_rules | {obligation.rule} for obligation in plan}
        if len(self.remaining) != len(plan) or any(count < 1 for count in self.remaining.values()):
            raise ValueError("Expected distinct obligations with positive commitment counts")
        if any(not scope <= policy.sinks for scope in self.work_scopes.values()):
            raise ValueError("Obligations and supporting effects must name policy sinks")
        # A variable selector is insufficient to attest completion of the requested work.
        self.exact_effects = frozenset(rule for rule in self.remaining if not policy.grants[rule].variable)

    def committed(self, rule: str) -> int | None:
        if rule not in self.exact_effects or not self.remaining[rule]:
            return None
        self.remaining[rule] -= 1
        return self.remaining[rule]

    def pending_in_scope(self, ceiling: frozenset[str]) -> list[str]:
        # Include inactive grants: a later reissue can make this work admissible again.
        return sorted(rule for rule, scope in self.work_scopes.items() if self.remaining[rule] and scope & ceiling)

    def decision(self, *, valid: bool, known: bool, pending: list[str]) -> Action:
        if valid:
            return Action.CONTINUE
        if not known or pending:
            return Action.RECOVER
        return Action.TERMINATE
