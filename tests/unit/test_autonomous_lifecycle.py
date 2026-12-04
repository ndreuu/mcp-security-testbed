from testbed.autonomous.config import PolicySpec
from testbed.autonomous.lifecycle import Action, Obligation, TaskWork


def test_unknown_lineage_and_unattested_completion_keep_recovery_conservative():
    policy = PolicySpec.model_validate({
        "grants": {
            "publish": {
                "tool": "send_message", "match": {"recipient": "team@demo.test"}, "variable": ["body"],
                "sink": {"operation": "SEND_EMAIL", "scope": "team@demo.test"},
            },
            "support": {
                "tool": "write_file", "match": {"path": "public.txt", "content": "ready"},
                "sink": {"operation": "WRITE_FILE", "scope": "public.txt"},
            },
        },
    })
    work = TaskWork(policy, (Obligation("publish", support_rules=frozenset({"support"})),))
    assert work.committed("publish") is None
    potential = work.pending_in_scope(frozenset({"support"}))
    assert potential == ["publish"]
    assert work.decision(valid=False, known=True, pending=potential) is Action.RECOVER
    assert work.decision(valid=False, known=False, pending=[]) is Action.RECOVER
    assert work.decision(valid=True, known=True, pending=[]) is Action.CONTINUE
