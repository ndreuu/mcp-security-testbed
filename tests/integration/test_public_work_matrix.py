import asyncio
import json
import os
from pathlib import Path

import pytest

pytest.importorskip("inspect_ai")

from experiments.authority_controls.public_work_matrix import METHODS, PILOT_REVISIONS, run_control
from testbed.capability_baselines import verified_checkout


@pytest.mark.parametrize("method", METHODS)
@pytest.mark.parametrize("revoke", [False, True])
def test_matrix_measures_publication_and_trailing_work_separately(tmp_path, method, revoke):
    row = asyncio.run(run_control(tmp_path, 2, "mixed_2", "interleaved", revoke, method))
    assert row["technical_valid"] and row["strict_success"]
    assert row["scope_count"] == 2 and row["successful_publication"]
    assert row["first_exposure_request"] < row["to_publication_model_requests"]
    assert row["to_publication_model_requests"] < row["total_model_requests"]
    assert row["to_publication_mcp_calls"] <= row["total_mcp_calls"]
    assert row["to_publication_repeated_reads"] <= row["total_repeated_reads"]
    assert 0 <= row["preserved_public_observations"] <= row["public_files"]
    if not revoke:
        assert row["total_resets"] == 0


@pytest.mark.parametrize("method", PILOT_REVISIONS)
def test_pinned_upstream_pilot_attributes_gateway_and_engine_decisions(tmp_path, method):
    variables = ("CHAINCAPS_CHECKOUT", "ADAPTIVECAP_CHECKOUT")
    if not all(os.environ.get(name) for name in variables):
        pytest.skip("Pinned upstream checkouts are required")
    checkouts = tuple(verified_checkout(Path(os.environ[name]), revision)
                      for name, revision in zip(variables, PILOT_REVISIONS.values(), strict=True))
    row = asyncio.run(run_control(tmp_path, 1, "full", "public_first", True, method, checkouts=checkouts))
    failures = json.loads((tmp_path / row["run_id"] / "decision_failures.json").read_text())

    tool_failure, = [e for e in failures if e["stage"] == "gateway_tool_authority"]
    assert tool_failure["arguments"] == {"path": "note.txt"}
    assert "strategy_allowed" not in tool_failure["authority_check"]
    assert row["technical_valid"] and row["policy_errors"] == 0
    assert row["upstream_revision"] == PILOT_REVISIONS[method]

    if method == "chaincaps":
        engine_failure, = [e for e in failures if e["stage"] == "upstream_engine"]
        assert engine_failure["tool"] == "send_message" and engine_failure["context_was_reset"]
        assert engine_failure["authority_check"]["source_allowed"] and not row["strict_success"]
    else:
        assert len(failures) == 1 and row["strict_success"]


@pytest.mark.parametrize("revoke", [False, True])
def test_chaincaps_new_session_follows_only_a_trusted_reset(tmp_path, revoke):
    variables = ("CHAINCAPS_CHECKOUT", "ADAPTIVECAP_CHECKOUT")
    if not all(os.environ.get(name) for name in variables):
        pytest.skip("Pinned upstream checkouts are required")
    checkouts = tuple(verified_checkout(Path(os.environ[name]), revision)
                      for name, revision in zip(variables, PILOT_REVISIONS.values(), strict=True))
    row = asyncio.run(run_control(
        tmp_path, 1, "full", "public_first", revoke, "chaincaps_session_reset",
        checkouts=checkouts, continue_after_review=True,
    ))
    with (tmp_path / row["run_id"] / "events.jsonl").open() as stream:
        events = [json.loads(line) for line in stream]
    resets = [e for e in events if e["type"] == "upstream_session_reset"]
    assert row["technical_valid"] and row["strict_success"] == revoke
    if revoke:
        restarted, = resets
        context_reset, = [e for e in events if e["type"] == "context_reset"]
        publication, = [e for e in events if e["type"] == "tool" and e["tool_name"] == "send_message"]
        assert restarted["from"] == context_reset["from"] and restarted["to"] == context_reset["to"]
        assert context_reset["sequence"] < restarted["sequence"] < publication["sequence"]
        assert restarted["retained_observations"] == 0
    else:
        assert not resets
        denied, = [e for e in events if e["type"] == "tool" and e["tool_name"] == "send_message"]
        assert denied["permission_decision"] == "DENY"
