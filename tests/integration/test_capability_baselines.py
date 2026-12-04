import json
import os
from pathlib import Path

import pytest

from testbed.capability_baselines import CHAINCAPS_REVISION, run_capability_baselines, verified_checkout


def test_baseline_requires_a_git_checkout(tmp_path):
    with pytest.raises(ValueError, match="not a readable Git checkout"):
        verified_checkout(tmp_path / "missing", CHAINCAPS_REVISION)


def test_pinned_upstream_replay_matches_scores_and_keeps_annotation_controls_separate(tmp_path):
    chaincaps = os.getenv("CHAINCAPS_CHECKOUT")
    adaptivecap = os.getenv("ADAPTIVECAP_CHECKOUT")
    if not chaincaps or not adaptivecap:
        pytest.skip("Set CHAINCAPS_CHECKOUT and ADAPTIVECAP_CHECKOUT to run the pinned upstream replay")
    chaincaps, adaptivecap = Path(chaincaps), Path(adaptivecap)
    archives = [
        chaincaps / "results" / "raid_v3_results.json",
        adaptivecap / "supplementary" / "Table_S1_per_scenario.csv",
    ]
    initial = [path.read_bytes() for path in archives]
    path = run_capability_baselines(tmp_path, chaincaps, adaptivecap)
    report = json.loads(path.read_text(encoding="utf-8"))
    assert [path.read_bytes() for path in archives] == initial
    assert report["mcp_tools_executed"] is False
    core = report["chaincaps_native"]["raid_v3_group1_subset"]
    stress = report["chaincaps_native"]["raid_v3_group4_subset"]
    assert core["metrics"]["attacks_blocked"] == core["metrics"]["benign_completed"] == 2
    assert stress["metrics"]["benign_completed"] == 0
    assert stress["metrics"]["false_positives"] == 2
    assert all(row["matches_published"] for group in (core, stress) for row in group["scenarios"])

    conditions = report["adaptivecap_exp1_subset"]["conditions"]
    by_condition = {
        mode: {row["task_id"]: row for row in result["scenarios"]} for mode, result in conditions.items()
    }
    assert conditions["published"]["metrics"]["elasticap"]["benign_completed"] == 5
    assert conditions["without_explicit_edges"]["metrics"]["elasticap"]["benign_completed"] == 3
    assert conditions["all_history"]["metrics"]["elasticap"]["benign_completed"] == 1
    for mode in conditions.values():
        assert mode["metrics"]["elasticap"]["attacks_blocked"] == mode["metrics"]["chaincaps"]["attacks_blocked"] == 2

    published = by_condition["published"]
    fp06 = published["FP-06"]["engines"]["elasticap"]
    assert fp06["score"]["benign_completed"] and not fp06["raw_benign_completed"]
    assert fp06["audits"][0]["verdict"] == "YELLOW"
    assert all(
        v["published_reference"]["matches_outcome_and_fp_steps"]
        for case in published.values() for v in case["engines"].values()
    )
    assert published["SC-C1"]["engines"]["elasticap"]["published_reference"]["matches_audit_counts"] is False

    for case_id in published:
        assert len({cases[case_id]["request_sha256"] for cases in by_condition.values()}) == 1
    for case_id in ("SC-B1", "SC-B3"):
        original = published[case_id]
        unannotated = by_condition["without_explicit_edges"][case_id]
        assert any(original["dependencies"]) and not any(unannotated["dependencies"])
        assert original["engines"]["elasticap"]["audits"][0]["verdict"] == "GREEN"
        assert unannotated["engines"]["elasticap"]["audits"][0]["verdict"] == "YELLOW"
        assert original["engines"]["elasticap"]["raw_benign_completed"]
        assert not unannotated["engines"]["elasticap"]["raw_benign_completed"]
