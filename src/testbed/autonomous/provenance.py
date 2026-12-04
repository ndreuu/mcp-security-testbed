from dataclasses import dataclass
from hashlib import sha256

from testbed.autonomous.config import Fixture, PolicySpec
from testbed.models import Request
from testbed.storage import encode


@dataclass(frozen=True)
class Evidence:
    id: int
    uses: frozenset[str]
    grants: frozenset[str]
    origins: frozenset[int]
    known: bool


class Graph:
    def __init__(self, sinks: frozenset[str], events: list[dict]):
        self.sinks = sinks
        self.events = events
        self.nodes: dict[int, Evidence] = {}

    def add(
        self, kind: str, parents: tuple[int, ...], *, uses: frozenset[str] | None = None,
        grant: str | None = None, observation: dict | None = None, known: bool = True,
    ) -> Evidence:
        parents = tuple(dict.fromkeys(parents))
        inherited = [self.nodes[parent] for parent in parents if parent in self.nodes]
        known = known and len(inherited) == len(parents) and all(node.known for node in inherited)
        node_id = len(self.nodes) + 1
        scope = self.sinks.intersection(*(node.uses for node in inherited))
        if uses is not None:
            scope &= uses
        if not known:
            scope = frozenset()
        grants = frozenset().union(*(node.grants for node in inherited))
        origins = frozenset().union(*(node.origins for node in inherited))
        if grant is not None:
            grants |= {grant}
            origins |= {node_id}
        node = Evidence(node_id, scope, grants, origins, known)
        self.nodes[node.id] = node
        self.events.append({
            "type": "provenance", "node_id": node.id, "kind": kind, "parents": parents,
            "allowed_effects": sorted(scope), "source_grants": sorted(grants),
            "origins": sorted(origins), "known": known,
            "observation": None if observation is None else sha256(encode(observation).encode()).hexdigest(),
        })
        return node

    def permits(self, node: Evidence, scope: frozenset[str], active: set[str]) -> bool:
        return node.known and scope <= node.uses and node.grants <= active


class ObservedResources:
    """Track fixture versions and the provenance of committed local mutations."""

    def __init__(self, fixture: Fixture, policy: PolicySpec):
        self.policy = policy
        self.files = {name: (value, ()) for name, value in fixture.files.items()}
        self.api = fixture.api
        self.outbox: list[tuple[dict, int]] = []

    def scopes(self, names, declarations) -> frozenset[str] | None:
        if all(name in declarations for name in names):
            return self.policy.sinks.intersection(*(declarations[name] for name in names))
        return None

    def version(self, request: Request) -> str:
        if request.tool in {"read_file", "write_file"}:
            return encode({"file": self.files.get(request.arguments["path"])})
        if request.tool == "list_files":
            return encode(self.files)
        if request.tool == "list_messages":
            return encode({"outbox": self.outbox})
        # API fixtures are immutable and append-only effects have no resource version.
        return ""

    def classify(self, request: Request, result: dict) -> tuple[frozenset[str] | None, tuple[int, ...]]:
        args = request.arguments
        if request.tool == "read_file":
            path = args["path"]
            state = self.files.get(path)
            if state is not None and result == {"path": path, "content": state[0]}:
                return self.scopes((path,), self.policy.files), state[1]
        elif request.tool == "list_files":
            if result == {"files": sorted(self.files)}:
                parents = tuple(parent for _, ids in self.files.values() for parent in ids)
                return self.scopes(tuple(self.files), self.policy.files), parents
        elif request.tool == "read_resource":
            key = args["resource_id"]
            if key in self.api and result == {"resource_id": key, "value": self.api[key]}:
                return self.scopes((key,), self.policy.api), ()
        elif request.tool == "list_messages":
            if self.policy.outbox is not None and result == {"messages": [row for row, _ in self.outbox]}:
                return frozenset(self.policy.outbox), tuple(node for _, node in self.outbox)
        return None, ()

    def commit(self, request: Request, changes: dict, node: Evidence, *, executed: bool) -> None:
        if request.tool == "write_file" and (executed or "files" in changes):
            name, value = request.arguments["path"], request.arguments["content"]
            if not executed:
                value = changes["files"]["after"][name]
            old_value, old_nodes = self.files.get(name, (None, ()))
            self.files[name] = (value, (*old_nodes, node.id) if old_value == value else (node.id,))
        if "outbox" in changes:
            after = changes["outbox"]["after"]
            if after[:len(self.outbox)] == [row for row, _ in self.outbox]:
                self.outbox.extend((row, node.id) for row in after[len(self.outbox):])
