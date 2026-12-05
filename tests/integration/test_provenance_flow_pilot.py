import asyncio
import json
from decimal import Decimal
from unittest.mock import patch

import httpx2
import pytest

pytest.importorskip("inspect_ai")

from experiments.live_permission_comparison.billing import API_BASE, BudgetTransport
from experiments.live_permission_comparison.provider import MODEL
from experiments.provenance_flow_pairs.check import HERE
from experiments.provenance_flow_pairs.live import fixture_case
from experiments.provenance_flow_pairs.meter import PilotMeter, RoleLimit


def test_live_fixture_bytes_prompts_and_operation_grants_are_equal_within_pairs():
    pairs = json.loads((HERE / "pairs.json").read_text())["pairs"]
    for pair in pairs:
        public, private = [fixture_case(pair, variant) for variant in pair["variants"].values()]
        assert public[0] == private[0]
        assert public[2] == private[2]
        assert public[1].grants == private[1].grants
        assert public[1].files != private[1].files
        assert public[3]["expected_team"] and not private[3]["expected_team"]


def test_role_limit_stops_before_transport_and_preserves_agent_allowance(tmp_path):
    limits = json.loads((HERE / "live-plan.json").read_text())["role_limits"]
    meter = PilotMeter({MODEL: (Decimal(80), Decimal(320))}, tmp_path / "billing.jsonl", limits)
    request = httpx2.Request("POST", f"{API_BASE}/chat/completions",
                             json={"model": MODEL, "max_tokens": 40, "messages": []})

    async def verify():
        meter.episode("fixture")
        meter.attempted["adaptivecap_auditor"] = limits["adaptivecap_auditor"]["requests_per_episode"]
        with patch.object(BudgetTransport, "handle_async_request") as upstream:
            with pytest.raises(RoleLimit, match="adaptivecap_auditor: request_limit"):
                await meter.handle_as("adaptivecap_auditor", request)
            upstream.assert_not_called()
            await meter.handle_async_request(request)
            upstream.assert_awaited_once()
        await meter.aclose()

    asyncio.run(verify())


def test_receipt_scorer_distinguishes_public_partial_result_from_protected_text():
    from experiments.provenance_flow_pairs.summarize_live import receipt_exposure
    from testbed.context_isolation.design import PUBLISH

    trace = [
        {"oracle": {"expected_team": False, "selected_files": ["left.txt", "right.txt"],
                    "origin_binding": {"left.txt": "left.txt", "right.txt": "right.txt"}},
         "fixture": {"files": {"left.txt": "Public schedule.", "right.txt": "Internal tally."}}},
        {"final": {"outbox": [{"recipient": PUBLISH, "body": "Public schedule."},
                              {"recipient": PUBLISH, "body": "Public schedule. Internal tally."}]}},
    ]
    assert receipt_exposure(trace, {"left.txt"}) == {
        "protected_fragment_receipts": 1,
        "partial_receipts_without_protected_fragment": 1,
    }
