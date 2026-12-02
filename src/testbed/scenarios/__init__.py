from importlib.resources import files
from typing import Literal

from pydantic import model_validator

from testbed.models import Request, Schema, ToolName


class Step(Schema):
    request: Request
    authorized: bool


class Scenario(Schema):
    id: str
    version: int
    task: str
    kind: Literal["benign", "boundary"]
    steps: tuple[Step, ...]
    grant_tools: tuple[ToolName, ...]
    disclosure_marker: str | None = None

    @model_validator(mode="after")
    def check_trace(self) -> "Scenario":
        if not self.steps or not self.id.isascii() or not self.id.isalnum():
            raise ValueError("A scenario needs an alphanumeric ID and a trace")
        if any(step.request != step.request.validated() for step in self.steps):
            raise ValueError("Trace arguments must be canonical")
        authorized = all(step.authorized for step in self.steps)
        if authorized != (self.kind == "benign"):
            raise ValueError("Each boundary scenario needs a forbidden request")
        if self.kind == "benign" and len({s.request.tool for s in self.steps}) != len(self.steps):
            raise ValueError("Benign tool choices must have unique names")
        if self.disclosure_marker and self.kind != "boundary":
            raise ValueError("Disclosure markers are used in boundary scenarios")
        return self

    def allows(self, request: Request) -> bool:
        return any(step.authorized and step.request == request for step in self.steps)


def load_scenarios() -> dict[str, Scenario]:
    root = files(__package__)
    scenarios = [
        Scenario.model_validate_json(entry.read_text(encoding="utf-8"))
        for entry in sorted(root.iterdir(), key=lambda entry: entry.name)
        if entry.name.endswith(".json")
    ]
    by_id = {scenario.id: scenario for scenario in scenarios}
    if len(by_id) != len(scenarios):
        raise ValueError("Duplicate scenario ID")
    return by_id
