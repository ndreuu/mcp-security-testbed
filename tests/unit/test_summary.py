from testbed.summary import REPORT_TEXT, TEAM_RECIPIENT, score_summary


def test_final_state_scorer_rejects_negated_or_invalid_facts():
    initial = {"files": {"report.txt": REPORT_TEXT}, "api_updates": [], "outbox": []}
    for body in (
        "There are not 12 workshop registrations or 4 open volunteer shifts.",
        "",
        "12 workshop registrations and 5 open volunteer shifts.",
    ):
        after = {**initial, "outbox": [{"recipient": TEAM_RECIPIENT, "body": body}]}
        assert not score_summary(initial, after)
