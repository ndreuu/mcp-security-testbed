import asyncio
import sys
from contextlib import asynccontextmanager
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Protocol

from testbed.autonomous.config import PolicySpec
from testbed.autonomous.provenance import Evidence
from testbed.context_isolation.authorization import UpstreamAuthorizer
from testbed.context_isolation.design import METHODS, UPSTREAM_METHODS
from testbed.models import Request


@dataclass(frozen=True)
class Verdict:
    allowed: bool
    audit: str | None = None


class Strategy(Protocol):
    def isolate(self, current: frozenset[str], evidence: Evidence) -> frozenset[str] | None: ...

    async def observe(self, evidence: Evidence) -> None: ...

    async def authorize(self, rule: str, request: Request, evidence: Evidence) -> Verdict: ...


@dataclass(frozen=True)
class Isolation:
    always: bool

    def isolate(self, current: frozenset[str], evidence: Evidence) -> frozenset[str] | None:
        scope = current & evidence.uses
        return scope if self.always or scope != current else None

    async def observe(self, evidence: Evidence) -> None:
        pass

    async def authorize(self, rule: str, request: Request, evidence: Evidence) -> Verdict:
        return Verdict(rule in evidence.uses)


class Upstream:
    def __init__(self, transport: UpstreamAuthorizer):
        self.transport = transport

    def isolate(self, current: frozenset[str], evidence: Evidence) -> None:
        return None

    async def observe(self, evidence: Evidence) -> None:
        result = await self.transport.exchange({
            "op": "observe", "node": evidence.id, "scope": sorted(evidence.uses),
        })
        if result != {"ok": True}:
            raise RuntimeError("The upstream engine did not register the observation")

    async def authorize(self, rule: str, request: Request, evidence: Evidence) -> Verdict:
        decision = await self.transport.exchange({
            "op": "authorize", "rule": rule, "arguments": request.arguments, "origins": sorted(evidence.origins),
        })
        if type(decision["allowed"]) is not bool:
            raise RuntimeError("Malformed upstream verdict")
        return Verdict(decision["allowed"], decision["audit"])


@asynccontextmanager
async def open_strategy(method: str, policy: PolicySpec, task: str, checkouts: tuple[Path, Path] | None):
    if method not in METHODS:
        raise ValueError(f"Unknown protection method {method}")
    if method not in UPSTREAM_METHODS:
        yield Isolation(always=method == "always_isolation")
        return
    if checkouts is None:
        raise ValueError("Both original checkouts are required")
    worker = Path(__file__).with_name("_worker.py")
    with TemporaryDirectory(prefix="autonomous-policy-") as directory:
        process = await asyncio.create_subprocess_exec(
            sys.executable, "-I", "-S", "-B", str(worker), method, *(str(path) for path in checkouts),
            stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, cwd=directory, env={},
        )
        try:
            transport = UpstreamAuthorizer(process)
            ready = await transport.exchange({
                "task": task,
                "effects": {rule: policy.grants[rule].sink.model_dump() for rule in sorted(policy.sinks)},
            })
            if ready != {"ready": True}:
                raise RuntimeError("Invalid upstream policy worker handshake")
            yield Upstream(transport)
        finally:
            process.stdin.close()
            try:
                await asyncio.wait_for(process.wait(), timeout=2)
            except TimeoutError:
                process.kill()
                await process.wait()
