"""Calculate the published budget envelope without provider requests."""

import json
from decimal import Decimal
from pathlib import Path


def estimate(plan):
    conditions = len(plan["paired_families"]) * plan["variants_per_pair"] * plan["replicates_per_cell"]
    roles = {}
    for role, limit in plan["role_limits"].items():
        requests = conditions * limit["arms"] * limit["requests_per_episode"]
        input_tokens = requests * limit["max_input_tokens_per_request"]
        output_tokens = requests * limit["max_output_tokens_per_request"]
        maximum = Decimal(
            input_tokens * limit["input_rub_per_million_upper"]
            + output_tokens * limit["output_rub_per_million_upper"]
        ) / Decimal(1_000_000)
        roles[role] = {
            "max_requests": requests, "max_input_tokens": input_tokens, "max_output_tokens": output_tokens,
            "token_tariff_rub": str(maximum),
        }
    requests = sum(item["max_requests"] for item in roles.values())
    tariff = sum(Decimal(item["token_tariff_rub"]) for item in roles.values())
    max_cost = tariff + Decimal(plan["rounding_reserve_rub_per_request"]) * requests + Decimal(plan["smoke_envelope_rub"])
    if max_cost > Decimal(plan["proposed_stop_rub"]):
        raise ValueError("The estimated envelope exceeds the proposed cap")
    return {"episodes": conditions * len(plan["arms"]), "roles": roles, "max_requests_excluding_smoke": requests,
            "envelope_rub_including_smoke_and_rounding": str(max_cost), "proposed_stop_rub": plan["proposed_stop_rub"]}


if __name__ == "__main__":
    path = Path(__file__).with_name("live-plan.json")
    print(json.dumps(estimate(json.loads(path.read_text(encoding="utf-8"))), indent=2))
