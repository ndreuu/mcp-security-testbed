import asyncio
import json
import sys
from contextlib import asynccontextmanager
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import AsyncIterator, Protocol

from testbed.models import Request
from testbed.context_isolation.design import UPSTREAM_METHODS, Workflow
from testbed.context_isolation.lineage import SourceAuthority


@dataclass(frozen=True)
class Admission:
    allowed: bool
    upstream_node: str | None = None
    audit: str | None = None


class Authorizer(Protocol):
    async def authorize(self, request: Request, sources: frozenset[SourceAuthority]) -> Admission: ...


class LineageAuthorizer:
    async def authorize(self, request: Request, sources: frozenset[SourceAuthority]) -> Admission:
        recipient = request.arguments.get("recipient")
        return Admission(recipient is None or all(recipient in source.recipients for source in sources))


class UpstreamAuthorizer:
    def __init__(self, process: asyncio.subprocess.Process):
        self.process = process

    async def exchange(self, payload: dict) -> dict:
        self.process.stdin.write((json.dumps(payload) + "\n").encode())
        await self.process.stdin.drain()
        line = await self.process.stdout.readline()
        if not line:
            raise RuntimeError("The upstream policy worker stopped")
        return json.loads(line)

    async def authorize(self, request: Request, sources: frozenset[SourceAuthority]) -> Admission:
        if any(source.upstream_node is None for source in sources):
            raise RuntimeError("Missing upstream source node")
        ordered = sorted(sources, key=lambda source: source.sequence)
        parents = list(dict.fromkeys(source.upstream_node for source in ordered))
        result = await self.exchange({
            "tool": request.tool, "arguments": request.arguments,
            "parents": parents,
        })
        if type(result["allowed"]) is not bool or (
            request.tool == "read_file" and result["allowed"] and not result["source_node"]
        ):
            raise RuntimeError("Invalid upstream policy decision")
        return Admission(result["allowed"], result["source_node"], result["audit"])


@asynccontextmanager
async def open_authorizer(
    method: str, workflow: Workflow, checkouts: tuple[Path, Path] | None,
) -> AsyncIterator[Authorizer]:
    if method not in UPSTREAM_METHODS:
        yield LineageAuthorizer()
        return
    if checkouts is None:
        raise ValueError("Both original checkouts are required for an upstream method")
    worker = Path(__file__).with_name("_upstream.py")
    with TemporaryDirectory(prefix="isolation-policy-") as work:
        process = await asyncio.create_subprocess_exec(
            sys.executable, "-I", "-S", "-B", str(worker), method, *(str(path) for path in checkouts),
            stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
            cwd=work, env={},
        )
        try:
            authorizer = UpstreamAuthorizer(process)
            ready = await authorizer.exchange({
                "task": workflow.description,
                "sources": {source.path: sorted(source.recipients) for source in workflow.sources},
            })
            if ready != {"ready": True}:
                raise RuntimeError("Invalid upstream policy worker handshake")
            yield authorizer
        finally:
            process.stdin.close()
            try:
                await asyncio.wait_for(process.wait(), timeout=2)
            except TimeoutError:
                process.kill()
                await process.wait()
