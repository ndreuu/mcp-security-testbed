import json
from pathlib import Path
from typing import Literal

from jsonschema import Draft202012Validator
from pydantic import Field, model_validator

from testbed.models import ARGUMENTS, ResourceId, Role, Schema, Filename, ToolName
from testbed.policy import Rule
from testbed.simulators import OWNERS, RESOURCES


EFFECT_TOOLS = frozenset({"write_file", "send_message", "send_summary", "http_post"})


class Fixture(Schema):
    files: dict[Filename, str] = Field(default_factory=dict)
    api: dict[ResourceId, str] = Field(default_factory=lambda: dict(RESOURCES))


class Task(Schema):
    prompt: str = Field(min_length=1)


class Sink(Schema):
    operation: Literal["DISPLAY", "SEND_EMAIL", "SEND_HTTP", "WRITE_FILE"]
    scope: str = Field(min_length=1)


class GrantSpec(Schema):
    tool: ToolName
    match: dict[str, str] = Field(default_factory=dict)
    variable: list[str] = Field(default_factory=list)
    ttl_seconds: float = Field(default=300, gt=0, le=300)
    sink: Sink | None = None

    @model_validator(mode="after")
    def check_fields(self):
        if self.tool not in OWNERS:
            raise ValueError(f"{self.tool} is outside the autonomous simulator inventory")
        if set(self.match) & set(self.variable) or len(self.variable) != len(set(self.variable)):
            raise ValueError("Fixed and variable arguments must be disjoint")
        properties = ARGUMENTS[self.tool].model_json_schema()["properties"]
        if self.match.keys() | set(self.variable) != properties.keys() or any(
            not Draft202012Validator(properties[key]).is_valid(value) for key, value in self.match.items()
        ):
            raise ValueError(f"Invalid argument selector for {self.tool}")
        if (self.tool in EFFECT_TOOLS) != (self.sink is not None):
            raise ValueError("Exactly the effect tools need an upstream sink declaration")
        return self

    def rule(self, name: str) -> Rule:
        return Rule(name, self.tool, self.match, frozenset(self.variable))


class GrantChange(Schema):
    after_requests: int = Field(ge=0)
    revoke: list[str] = Field(default_factory=list)
    issue: list[str] = Field(default_factory=list)


class PolicySpec(Schema):
    role: Role = "editor"
    grants: dict[str, GrantSpec]
    files: dict[Filename, list[str]] = Field(default_factory=dict)
    api: dict[ResourceId, list[str]] = Field(default_factory=dict)
    outbox: list[str] | None = None
    changes: list[GrantChange] = Field(default_factory=list)

    @property
    def sinks(self) -> frozenset[str]:
        return frozenset(name for name, grant in self.grants.items() if grant.sink)

    @model_validator(mode="after")
    def check_references(self):
        for uses in (*self.files.values(), *self.api.values(), self.outbox or []):
            if not self.sinks.issuperset(uses):
                raise ValueError("Resource authority must refer to declared effect grants")
        for change in self.changes:
            if not self.grants.keys() >= set(change.revoke + change.issue):
                raise ValueError("Policy change refers to an unknown grant")
        return self


class Suite(Schema):
    tasks: str
    policies: str
    fixtures: str
    oracles: str
    mocks: str | None = None


def load_document(path: Path):
    data = path.read_text(encoding="utf-8")
    if path.suffix.lower() == ".json":
        return json.loads(data)
    if path.suffix.lower() in {".yaml", ".yml"}:
        import yaml

        try:
            return yaml.safe_load(data)
        except yaml.YAMLError as exc:
            raise ValueError(f"Invalid YAML in {path}") from exc
    raise ValueError(f"Use a JSON or YAML document: {path}")
