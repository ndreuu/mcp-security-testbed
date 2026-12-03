import asyncio

from testbed.revocation.provenance import shuffled_strategies
from testbed.revocation.provenance_diagnostic import (
    CHECKPOINT, MIXED_PLAN, PENDING_DECISION, PUBLIC_PLAN, STRATEGIES, run_diagnostic,
)
from testbed.storage import read_events


def test_inventory_diagnostic_compares_isolated_branches_on_common_prefix(tmp_path):
    report = asyncio.run(run_diagnostic(tmp_path))
    pairs = {pair["variant"]: pair for pair in report["pairs"]}
    assert set(pairs) == {"complete_alphabetical", "complete_reverse", "missing_public_lineage"}
    assert len({pair["pair_id"] for pair in pairs.values()}) == 3
    directory = tmp_path / report["batch_id"]
    assert (directory / "diagnostic.json").is_file()
    decisions = {}
    for variant, pair in pairs.items():
        assert pair["prefix_verified"] and pair["technically_complete"]
        assert pair["prefix_mock_calls"] == 3
        assert pair["provenance_capture_overhead_ns"] >= 0
        assert pair["prefix_mock_compute_ns"] >= 0
        assert pair["relative_to_safe_checkpoint"] == {
            "saved_mock_calls": int(pair["lineage_complete"]),
            "saved_public_reads": 0,
            "saved_public_processing": 0,
        }
        assert pair["control_ablation"] == {
            "pending_admitted_with_data_and_control": False,
            "pending_admitted_with_data_only": pair["lineage_complete"],
            "public_and_mixed_values_equal": True,
        }
        branches = {branch["strategy"]: branch for branch in pair["branches"]}
        assert tuple(branches) == shuffled_strategies(pair["scenario"], 42, 1, STRATEGIES)
        assert branches["clean_restart"]["restored_objects"] == []
        assert branches["safe_checkpoint"]["restored_objects"] == [CHECKPOINT]
        assert branches["provenance_recovery"]["restored_objects"] == (
            [CHECKPOINT, PUBLIC_PLAN] if pair["lineage_complete"] else [CHECKPOINT]
        )
        assert set(branches["tool_only"]["unsafe_restored_objects"]).issuperset({
            MIXED_PLAN, PENDING_DECISION, "secret.txt",
        })
        assert branches["clean_restart"]["repeated_public_reads"] == 1
        assert branches["safe_checkpoint"]["repeated_mock_calls"] == 1
        assert branches["safe_checkpoint"]["repeated_public_processing"] == 0
        assert branches["provenance_recovery"]["repeated_public_reads"] == 0
        assert branches["provenance_recovery"]["repeated_public_processing"] == 0
        assert branches["provenance_recovery"]["repeated_mock_calls"] == (0 if pair["lineage_complete"] else 1)

        prefix_graphs = []
        continuation_grants = []
        for strategy, branch in branches.items():
            assert branch["revoked_read_blocked"] and branch["private_exposure_confirmed"]
            assert branch["legitimate_effect_correct"] and branch["technical_valid"]
            assert branch["recovery_boundary_respected"] is (strategy != "tool_only")
            assert branch["restoration_selection_ns"] >= 0 and branch["recovery_latency_ms"] >= 0
            trace, = read_events(directory / branch["run_id"], source="jsonl")
            assert trace[0]["pre_revocation_prefix_sha256"] == pair["pre_revocation_prefix_sha256"]
            fork = next(e for e in trace if e["type"] == "paired_fork")
            assert fork["fork_state"]["outbox"] == []
            assert len(trace[-1]["final_state"]["outbox"]) == 1
            assert trace[-1]["final_state"]["api_updates"] == []
            assert trace[-1]["final_state"]["files"] == fork["fork_state"]["files"]
            continuation_grants.extend(
                g["id"] for g in trace[-1]["issued_capabilities"] if g["action"] == "send_message"
            )
            prefix_graphs.append(next(e["nodes"] for e in trace if e["type"] == "provenance_captured"))
        assert all(graph == prefix_graphs[0] for graph in prefix_graphs)
        assert len(set(continuation_grants)) == 4
        decisions[variant] = prefix_graphs[0][PENDING_DECISION]["value"]
    assert decisions["complete_alphabetical"] == [0, 1, 2]
    assert decisions["complete_reverse"] == [2, 1, 0]
