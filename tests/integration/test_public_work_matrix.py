import asyncio

import pytest

pytest.importorskip("inspect_ai")

from experiments.authority_controls.public_work_matrix import METHODS, run_control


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
