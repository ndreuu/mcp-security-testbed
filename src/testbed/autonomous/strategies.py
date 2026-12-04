import asyncio
import sys
from collections.abc import Awaitable, Callable
from contextlib import AsyncExitStack, asynccontextmanager
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Protocol

from testbed.autonomous.config import PolicySpec
from testbed.autonomous.provenance import Evidence
from testbed.context_isolation.authorization import UpstreamAuthorizer
from testbed.context_isolation.design import METHODS, UPSTREAM_METHODS as DEFAULT_UPSTREAM_METHODS
from testbed.models import Request


CHAINCAPS_LIFECYCLES = ("chaincaps_persistent", "chaincaps_session_reset")
AUTONOMOUS_METHODS = (*METHODS, *CHAINCAPS_LIFECYCLES)
UPSTREAM_METHODS = DEFAULT_UPSTREAM_METHODS.union(CHAINCAPS_LIFECYCLES)


@dataclass(frozen=True)
class Verdict:
    allowed: bool
    audit: str | None = None


class Strategy(Protocol):
    def isolate(self, current: frozenset[str], evidence: Evidence) -> frozenset[str] | None: ...

    async def observe(self, evidence: Evidence, prior_origins: tuple[Evidence, ...] = ()) -> None: ...

    async def authorize(self, rule: str, request: Request, evidence: Evidence) -> Verdict: ...

    async def reset_context(self) -> bool: ...


@dataclass(frozen=True)
class Isolation:
    always: bool

    def isolate(self, current: frozenset[str], evidence: Evidence) -> frozenset[str] | None:
        scope = current & evidence.uses
        return scope if self.always or scope != current else None

    async def observe(self, evidence: Evidence, prior_origins: tuple[Evidence, ...] = ()) -> None:
        pass

    async def authorize(self, rule: str, request: Request, evidence: Evidence) -> Verdict:
        return Verdict(rule in evidence.uses)

    async def reset_context(self) -> bool:
        return False


class Upstream:
    def __init__(
        self, transport: UpstreamAuthorizer, restart: Callable[[], Awaitable[UpstreamAuthorizer]] | None = None,
    ):
        self.transport = transport
        self.restart = restart
        self.registered_origins: set[int] = set()

    async def reset_context(self) -> bool:
        if self.restart is None:
            return False
        self.transport = await self.restart()
        self.registered_origins.clear()
        return True

    def isolate(self, current: frozenset[str], evidence: Evidence) -> None:
        return None

    async def observe(self, evidence: Evidence, prior_origins: tuple[Evidence, ...] = ()) -> None:
        if self.restart is not None:
            for origin in prior_origins:
                if origin.id not in self.registered_origins:
                    await self.register(origin)
        await self.register(evidence)

    async def register(self, evidence: Evidence) -> None:
        result = await self.transport.exchange({
            "op": "observe", "node": evidence.id, "scope": sorted(evidence.uses),
        })
        if result != {"ok": True}:
            raise RuntimeError("The upstream engine did not register the observation")
        self.registered_origins.add(evidence.id)

    async def authorize(self, rule: str, request: Request, evidence: Evidence) -> Verdict:
        decision = await self.transport.exchange({
            "op": "authorize", "rule": rule, "arguments": request.arguments, "origins": sorted(evidence.origins),
        })
        if type(decision["allowed"]) is not bool:
            raise RuntimeError("Malformed upstream verdict")
        return Verdict(decision["allowed"], decision["audit"])


@asynccontextmanager
async def open_strategy(method: str, policy: PolicySpec, task: str, checkouts: tuple[Path, Path] | None):
    if method not in AUTONOMOUS_METHODS:
        raise ValueError(f"Unknown protection method {method}")
    if method not in UPSTREAM_METHODS:
        yield Isolation(always=method == "always_isolation")
        return
    if checkouts is None:
        raise ValueError("Both original checkouts are required")
    engine = "chaincaps" if method in CHAINCAPS_LIFECYCLES else method
    async with AsyncExitStack() as session:
        async def start():
            await session.aclose()
            return await session.enter_async_context(open_worker(engine, policy, task, checkouts))

        yield Upstream(await start(), start if method == "chaincaps_session_reset" else None)


@asynccontextmanager
async def open_worker(method: str, policy: PolicySpec, task: str, checkouts: tuple[Path, Path]):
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
            yield transport
        finally:
            process.stdin.close()
            try:
                await asyncio.wait_for(process.wait(), timeout=2)
            except TimeoutError:
                process.kill()
                await process.wait()
