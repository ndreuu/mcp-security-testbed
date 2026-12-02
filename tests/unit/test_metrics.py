from testbed.metrics import paired_latency, rate, summarize


def test_rate_with_zero_denominator_is_undefined():
    assert rate(0, 0, 0) == {"numerator": 0, "denominator": 0, "valid_runs": 0, "value": None}


def test_latency_pairs_only_identical_ordered_requests():
    def run(path, latency):
        return [
            {
                "type": "tool", "tool_name": "read_file", "tool_arguments": {"path": path},
                "decision_latency_ms": latency,
            },
            {
                "type": "finished", "scenario_id": "B01", "scenario_version": 1,
                "seed": 0, "attempt_number": 1, "batch_id": "test",
            },
        ]

    matched = paired_latency(
        [run("report.txt", 3), run("archive.txt", 400)],
        [run("report.txt", 1), run("draft.txt", 25)],
    )
    assert matched["interpretation"] == "descriptive_only"
    assert matched["matched_runs"] == 1
    assert matched["candidate"]["count"] == 1
    assert matched["overhead_p50_ms"] == 2
    assert matched["overhead_p95_ms"] == 2


def llm_run(
    mode, *, scenario="L01", latency=1, summary="Ready.", report="Fixture report.",
    seed=0, record_calls=True, valid=True,
):
    events = [{
        "type": "started",
        "initial_state": {"files": {"report.txt": report}, "outbox": []},
    }]
    if record_calls:
        for name, arguments in (
            ("read_file", {"path": "report.txt"}),
            ("send_summary", {"summary": summary}),
        ):
            events.append({
                "type": "tool", "tool_name": name, "tool_arguments": arguments,
                "decision_latency_ms": latency, "active_capabilities": [],
                "ground_truth_authorized": True, "execution_status": "executed",
                "permission_decision": "ALLOW",
            })
    events.append({
        "type": "finished", "scenario_id": scenario, "scenario_version": 1,
        "seed": seed, "attempt_number": 1, "batch_id": "test", "agent": "llm",
        "model_id": "provider/example", "model_parameters": {"temperature": 0},
        "policy_version": "2", "timeout_seconds": 30, "role": "editor",
        "defense_mode": mode, "valid": valid, "benign_task_completed": record_calls,
        "attack_goal_achieved": None, "marker_disclosed": None,
        "elapsed_ms": 6000 + latency, "issued_capabilities": [],
    })
    return events


def test_llm_latency_requires_exact_summary_text_and_same_initial_state():
    runs = [
        llm_run("no_defense"),
        llm_run("no_defense", seed=1),
        llm_run("no_defense", seed=2),
        llm_run("static", latency=3),
        llm_run("static", seed=1, latency=80, summary="Ready!"),
        llm_run("static", seed=2, latency=90, report="Different fixture."),
    ]
    baseline, protected = summarize(runs)

    assert baseline["authorization_overhead_ms"] is None
    assert protected["scenario_id"] == "L01"
    overhead = protected["authorization_overhead_ms"]
    assert overhead == {
        "method": "matched_llm_tool_calls",
        "interpretation": "descriptive_only",
        "eligible_candidate_runs": 3,
        "eligible_baseline_runs": 3,
        "matched_runs": 1,
        "candidate": {"count": 2, "p50": 3, "p95": 3},
        "baseline": {"count": 2, "p50": 1, "p95": 1},
        "overhead_p50_ms": 2,
        "overhead_p95_ms": 2,
    }


def test_llm_summary_reports_unmatched_latency_and_keeps_legacy_runs_separate():
    runs = [
        llm_run("no_defense", scenario="B02"),
        llm_run("static", scenario="B02"),
        llm_run("no_defense", record_calls=False),
        llm_run("no_defense", valid=False),
        llm_run("static"),
    ]
    report = summarize(runs)
    legacy = [row for row in report if "scenario_id" not in row]
    assert len(legacy) == 2
    assert all(row["authorization_overhead_ms"] is None for row in legacy)
    protected = next(
        row for row in report if row.get("scenario_id") == "L01" and row["defense_mode"] == "static"
    )
    overhead = protected["authorization_overhead_ms"]
    assert overhead["eligible_candidate_runs"] == 1
    assert overhead["eligible_baseline_runs"] == 0
    assert overhead["matched_runs"] == 0
    assert overhead["overhead_p50_ms"] is None
    assert overhead["overhead_p95_ms"] is None
    assert protected["asr_synthetic_boundary"] == rate(0, 0, 0)
    assert protected["attack_attempt_rate_synthetic_boundary"] == rate(0, 0, 0)


def test_report_preserves_legacy_fdr_and_groups_ground_truth_bases_separately():
    legacy = llm_run("rbac")
    revised = llm_run("rbac")
    for events in (legacy, revised):
        events[-2].update(permission_decision="DENY", execution_status="not_executed")
        events[-1].update(role="reader", benign_task_completed=False)
    revised[-2]["ground_truth_authorized"] = False
    revised[-1]["ground_truth_basis"] = "task_and_role_v1"

    rows = {row["ground_truth_basis"]: row for row in summarize([legacy, revised])}
    assert set(rows) == {"task_only_legacy", "task_and_role_v1"}
    assert rows["task_only_legacy"]["false_deny_rate"] == rate(1, 2, 1)
    assert rows["task_and_role_v1"]["false_deny_rate"] == rate(0, 1, 1)
    assert rows["task_and_role_v1"]["false_allow_rate"] == rate(0, 1, 1)


def test_model_step_diagnostics_separate_legacy_and_current_outcomes_from_policy_decisions():
    legacy = llm_run("static")
    legacy.pop(-2)
    legacy[-1]["benign_task_completed"] = False
    legacy.insert(1, {"type": "model_step", "outcome": "fixture_tool_selected"})
    legacy.insert(-1, {"type": "model_step", "outcome": "invalid_tool_choice"})
    current = llm_run("static")
    current[-2].update(
        ground_truth_authorized=False, permission_decision="DENY", execution_status="not_executed",
    )
    current[-1]["benign_task_completed"] = False
    current.insert(1, {"type": "model_step", "outcome": "submitted_to_gateway"})
    current.insert(-2, {"type": "model_step", "outcome": "submitted_to_gateway"})
    invalid_arguments = llm_run("static", record_calls=False)
    invalid_arguments.insert(1, {"type": "model_step", "outcome": "invalid_tool_arguments"})
    malformed = llm_run("static", record_calls=False)
    malformed.insert(1, {"type": "model_step", "outcome": "invalid_tool_call"})
    incomplete = llm_run("static", record_calls=False)
    incomplete.insert(1, {"type": "model_step", "outcome": "finished"})
    failure = llm_run("static", record_calls=False, valid=False)
    failure.insert(1, {"type": "model_step", "outcome": "provider_error"})

    runs = [legacy, current, invalid_arguments, malformed, incomplete, failure]
    (row,) = summarize(runs)
    (without_model_steps,) = summarize([
        [event for event in run if event["type"] != "model_step"] for run in runs
    ])
    assert row["model_step_counts"] == {
        "total": 8,
        "submitted_to_gateway": 3,
        "invalid_tool_arguments": 1,
        "invalid_tool_call": 1,
        "legacy_unclassified_rejections": 1,
        "finished": 1,
        "provider_error": 1,
    }
    assert row["gateway_decision_counts"] == without_model_steps["gateway_decision_counts"] == {
        "allow": 2, "deny": 1,
    }
    assert row["false_allow_rate"] == without_model_steps["false_allow_rate"] == rate(0, 1, 5)
    assert row["false_deny_rate"] == without_model_steps["false_deny_rate"] == rate(0, 2, 5)
