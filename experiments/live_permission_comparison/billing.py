"""Serial AITUNNEL metering from the previous 100 RUB lifecycle pilot (c5fb96b)."""

import json
from decimal import Decimal
from pathlib import Path

import httpx2

API_BASE = "https://api.aitunnel.ru/v1"
CATALOG = "https://api.aitunnel.ru/public/aitunnel/models/chat"
MODELS = ("gpt-4.1-mini", "gpt-4o-mini")
RUBLES_PER_RATE_UNIT = Decimal(1_000_000)
BUDGET = Decimal(100)
# Conservative allowance for provider message framing and tool schema serialization.
FRAMING_TOKENS = 4096


def nonnegative(value):
    try:
        amount = Decimal(str(value))
    except ArithmeticError as exc:
        raise ValueError("Invalid AITUNNEL amount") from exc
    if not amount.is_finite() or amount < 0:
        raise ValueError("Invalid AITUNNEL amount")
    return amount


async def tariffs():
    async with httpx2.AsyncClient(trust_env=False, follow_redirects=False, timeout=15) as client:
        response = await client.get(CATALOG)
        response.raise_for_status()
        catalog = response.json()
    rates = {}
    for model in MODELS:
        entry = catalog[model]
        if entry.get("price_tiers"):
            raise ValueError("This runner expects flat chat tariffs for both models")
        rates[model] = (nonnegative(entry["prompt_cost"]), nonnegative(entry["completion_cost"]))
    return rates


class CostGuardError(RuntimeError):
    pass


class BudgetTransport(httpx2.AsyncBaseTransport):
    def __init__(self, transport, rates, ledger_path: Path):
        self.transport = transport
        self.rates = rates
        self.ledger_path = ledger_path
        self.confirmed = Decimal(0)
        self.held = Decimal(0)
        self.unsettled = Decimal(0)
        self.halt_reason = None
        self.records = []
        self.label = "unassigned"

    def record(self, record):
        self.records.append(record)
        with self.ledger_path.open("a", encoding="utf-8") as ledger:
            ledger.write(json.dumps(record, sort_keys=True) + "\n")

    def reserve(self, request):
        if request.method != "POST" or str(request.url) != API_BASE + "/chat/completions":
            raise CostGuardError("Only AITUNNEL Chat Completions can be billed")
        payload = json.loads(request.content)
        model = payload.get("model")
        maximum = payload.get("max_completion_tokens", payload.get("max_tokens"))
        if model not in self.rates or type(maximum) is not int or not 1 <= maximum <= 400:
            raise CostGuardError("Missing or unsupported model or output limit")
        if payload.get("stream") or payload.get("n", 1) != 1 or any(
            tool.get("type") != "function" for tool in payload.get("tools", [])
        ):
            raise CostGuardError("Only non-streaming single-choice local function calls are metered")
        input_rate, output_rate = self.rates[model]
        upper_estimate = (
            (len(request.content) + FRAMING_TOKENS) * input_rate + maximum * output_rate
        ) / RUBLES_PER_RATE_UNIT
        return model, upper_estimate

    async def handle_async_request(self, request):
        if self.halt_reason or self.unsettled:
            raise CostGuardError("Further requests are disabled until the spend is reconciled")
        try:
            model, ceiling = self.reserve(request)
        except (CostGuardError, ValueError):
            self.halt_reason = "unsupported_request"
            raise
        if self.confirmed + self.held + ceiling > BUDGET:
            self.halt_reason = "budget_guard"
            raise CostGuardError("The prospective request would cross the local budget guard")

        self.unsettled = ceiling
        receipt = {"label": self.label, "model": model, "reserved_rub": str(ceiling)}
        try:
            result = await self.transport.handle_async_request(request)
            await result.aread()
            receipt.update(status=result.status_code, request_id=result.headers.get("x-request-id"))
            if not result.is_success:
                # A failed request can have uncertain billing. Never retry it here.
                self.halt_reason = "provider_error_without_confirmed_cost"
                try:
                    error = result.json().get("error") or {}
                    if isinstance(error, dict):
                        receipt["provider_error_code"] = error.get("code")
                        receipt["provider_error_type"] = error.get("type")
                except (ValueError, AttributeError):
                    pass
                return result
            document = result.json()
            usage = document.get("usage") or {}
            amount = usage.get("cost_rub")
            if amount is None:
                amount = result.headers.get("cost-rub")
            if result.headers.get("x-aitunnel-cost-pending", "").lower() == "true" or amount is None:
                self.halt_reason = "pending_or_missing_cost"
                return result
            confirmed = nonnegative(amount)
            self.confirmed += confirmed
            self.unsettled = Decimal(0)
            receipt.update(
                cost_rub=str(confirmed), response_model=document.get("model"),
                prompt_tokens=usage.get("prompt_tokens"), completion_tokens=usage.get("completion_tokens"),
                cached_tokens=(usage.get("prompt_tokens_details") or {}).get("cached_tokens"),
                output_capped=bool(result.headers.get("x-aitunnel-output-capped")),
            )
            if confirmed > ceiling or self.confirmed + self.held > BUDGET:
                self.halt_reason = "provider_cost_exceeded_reservation"
            elif receipt["output_capped"]:
                self.halt_reason = "provider_capped_output"
            return result
        except BaseException:
            self.halt_reason = self.halt_reason or "transport_or_billing_error"
            raise
        finally:
            self.record(receipt)

    async def aclose(self):
        await self.transport.aclose()
