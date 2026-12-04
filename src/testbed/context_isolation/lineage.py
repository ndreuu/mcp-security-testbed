from dataclasses import dataclass
from typing import Iterable


@dataclass(frozen=True)
class SourceAuthority:
    path: str
    grant_id: str
    content_sha256: str
    recipients: frozenset[str]
    sequence: int
    upstream_node: str | None = None


@dataclass(frozen=True)
class Node:
    id: int
    kind: str
    parents: tuple[int, ...]
    sources: frozenset[SourceAuthority]


class Lineage:
    def __init__(self) -> None:
        self.nodes: dict[int, Node] = {}

    def add(
        self, kind: str, parents: Iterable[int] = (), *, origin: SourceAuthority | None = None,
    ) -> Node:
        parents = tuple(dict.fromkeys(parents))
        sources = set(self.origins(parents))
        if origin is not None:
            sources.add(origin)
        node = Node(len(self.nodes) + 1, kind, parents, frozenset(sources))
        self.nodes[node.id] = node
        return node

    def origins(self, nodes: Iterable[int]) -> frozenset[SourceAuthority]:
        return frozenset(source for node in nodes for source in self.nodes[node].sources)

    def permits(self, nodes: Iterable[int], recipients: frozenset[str], active_grants: set[str]) -> bool:
        return all(
            source.grant_id in active_grants and recipients <= source.recipients
            for source in self.origins(nodes)
        )


def isolation_scope(
    method: str, workflow_recipients: frozenset[str], sources: frozenset[SourceAuthority],
) -> frozenset[str] | None:
    allowed = workflow_recipients.intersection(*(source.recipients for source in sources))
    if method == "always_isolation" or (
        method == "adaptive_context_isolation" and allowed != workflow_recipients
    ):
        return allowed
    return None
