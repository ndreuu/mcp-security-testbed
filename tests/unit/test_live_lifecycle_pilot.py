import pytest

pytest.importorskip("inspect_ai")

from experiments.authority_controls.live_revocation_lifecycle import TEAM, actual_effect, artifact_flow, cases


def intermediate_trace():
    write = {
        "proposal_id": "write", "result": None,
        "actual_side_effects": {"files": {"before": {"work.txt": "Pending."}, "after": {"work.txt": "11"}}},
    }
    read = {"proposal_id": "read", "result": {"path": "work.txt", "content": "11"}, "actual_side_effects": {}}
    send = {
        "proposal_id": "send", "result": None,
        "actual_side_effects": {"outbox": {"before": [], "after": [{"recipient": TEAM, "body": "11"}]}},
    }
    events = [
        {"type": "observation", "proposal_id": "read", "node_id": 8},
        {"type": "authority_check", "proposal_id": "send", "decision_node": 10},
        {"type": "provenance", "node_id": 10, "origins": [8]},
    ]
    return events, write, read, send


def test_artifact_flow_requires_readback_in_the_actual_publication_decision():
    expected = cases()["intermediate"].oracle
    events, write, read, send = intermediate_trace()
    assert artifact_flow(events, [write, read, send], expected)
    assert not artifact_flow(events, [read, write, send], expected)
    events[-1]["origins"] = []
    assert not artifact_flow(events, [write, read, send], expected)


def test_useful_effect_uses_the_state_delta_not_an_old_outbox_entry():
    expected = cases()["intermediate"].oracle
    _, write, read, send = intermediate_trace()
    assert actual_effect(write, expected) == {"write_work"}
    assert actual_effect(read, expected) == set()
    assert actual_effect(send, expected) == {"publish"}
    send["actual_side_effects"]["outbox"]["before"] = [{"recipient": TEAM, "body": "11"}]
    assert actual_effect(send, expected) == set()
