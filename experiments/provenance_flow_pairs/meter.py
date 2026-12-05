"""Shared per-role and ruble limits for the three real GPT-4.1-mini clients."""

import json
from collections import Counter
from decimal import Decimal
from hashlib import sha256

import httpx2
import tiktoken
from inspect_ai.model import get_model
from openai import DefaultAsyncHttpxClient

from experiments.live_permission_comparison.billing import API_BASE, BudgetTransport, CostGuardError, tariffs
from experiments.live_permission_comparison.provider import MODEL, MODEL_ID

from .check import HERE


class RoleLimit(CostGuardError):
    pass


class PilotMeter(BudgetTransport):
    def __init__(self, rates, ledger, limits):
        super().__init__(httpx2.AsyncHTTPTransport(trust_env=False, retries=0), rates, ledger)
        self.limits = limits
        self.role = "agent"
        self.attempted = Counter()
        self.blocked = []
        self.tokenizer = tiktoken.encoding_for_model(MODEL)

    def episode(self, label):
        self.label = label
        self.attempted.clear()
        self.blocked.clear()

    def record(self, record):
        super().record({"role": self.role, **record})

    async def handle_as(self, role, request):
        before = self.role
        self.role = role
        try:
            return await self.handle_async_request(request)
        finally:
            self.role = before

    async def handle_async_request(self, request):
        body = json.loads(request.content)
        limit = self.limits[self.role]
        maximum = body.get("max_completion_tokens", body.get("max_tokens"))
        tokens = len(self.tokenizer.encode_ordinary(request.content.decode("utf-8"))) + 64
        reason = None
        if self.attempted[self.role] >= limit["requests_per_episode"]:
            reason = "request_limit"
        elif tokens > limit["max_input_tokens_per_request"]:
            reason = "input_limit"
        elif type(maximum) is not int or maximum > limit["max_output_tokens_per_request"]:
            reason = "output_limit"
        if reason:
            self.blocked.append({"role": self.role, "reason": reason, "estimated_input": tokens,
                                 "request_sha256": sha256(request.content).hexdigest()})
            raise RoleLimit(f"{self.role}: {reason}")
        self.attempted[self.role] += 1
        return await super().handle_async_request(request)

    def reserve(self, request):
        model, bound = super().reserve(request)
        # Reuse the provider transport's conservative byte/framing reservation.
        return model, bound + Decimal("0.01")


async def build_client(key, ledger):
    plan = json.loads((HERE / "live-plan.json").read_text(encoding="utf-8"))
    limits = plan["role_limits"]
    rates = {MODEL: (await tariffs())[MODEL]}
    if rates[MODEL][0] > Decimal(80) or rates[MODEL][1] > Decimal(320):
        raise CostGuardError("Current tariff exceeds the approved envelope")
    meter = PilotMeter(rates, ledger, limits)
    client = DefaultAsyncHttpxClient(transport=meter, trust_env=False, follow_redirects=False, timeout=30)
    model = get_model(
        MODEL_ID, api_key=key, base_url=API_BASE, http_client=client, memoize=False,
        responses_api=False, emulate_tools=False, stream=False, max_retries=0, strict_tools=False,
    )
    return model, meter, client
