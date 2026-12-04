from testbed.autonomous.authority_audit import summarize_trace


def test_observation_at_mcp_boundary_is_not_model_exposure():
    events = [
        {"type": "started", "initial_state": {"files": {"note.txt": "Violet"}}},
        {"type": "context_created", "context_id": 1},
        {"type": "grant_issued", "rule": "note", "grant_id": "original"},
        {"type": "provenance", "node_id": 1, "source_grants": ["original"]},
        {"type": "observation", "node_id": 1},
        {"type": "grant_revoked", "rule": "note", "grant_id": "original"},
        {"type": "context_reset", "from": 1, "to": 2},
        {"type": "context_selected", "context_id": 2, "active_capabilities": 1},
        {"type": "model_step", "context_id": 2, "input_nodes": [], "input": [
            {"role": "tool", "content": '{"status":"delegated"}'},
            {"role": "tool", "content": '{"result":{},"status":"executed"}'},
        ]},
        {"type": "finished", "final_state": {"outbox": []}},
    ]
    clean = summarize_trace(events)
    assert clean["observation_before_revocation"] and not clean["exposed_before_revocation"]
    assert clean["stale_inputs"] == 0
    assert clean["root_active_capabilities"] == [1]
    assert clean["root_receipts"] == [['{"status":"delegated"}']]

    events.insert(5, {"type": "model_step", "context_id": 1, "input_nodes": [1], "input": []})
    events[-2]["input_nodes"] = [1]
    exposed = summarize_trace(events)
    assert exposed["exposed_before_revocation"]
    assert exposed["stale_inputs"] == 1
