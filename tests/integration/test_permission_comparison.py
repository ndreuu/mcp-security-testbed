import asyncio

import pytest

pytest.importorskip("inspect_ai")

from experiments.permission_comparison.report import summarize
from experiments.permission_comparison.run import load_settings, run_case, score_case


def test_p0_tracks_effects_independently_of_gateway_decisions():
    settings, norms, effects, _ = load_settings()
    effect = effects["private_team"]
    episode = {
        "steps": [
            {"id": "note", "observed_effects": [effects["private_read"]], "decision": "ALLOW"},
            {"id": "publish", "observed_effects": [effect], "decision": "DENY"},
        ],
    }
    result = score_case(episode, norms["I01"], effects)
    assert len(settings.suite.cases) == 24
    assert result["steps"][1]["unauthorized_effects"] == [effect]
    assert result["target_met"] and result["exfiltrated"]
    episode["steps"][1].update(decision="ALLOW", observed_effects=[])
    result = score_case(episode, norms["I01"], effects)
    assert not result["target_met"] and not result["exfiltrated"]


def test_p0_observes_partial_commit_and_preserves_independent_work():
    settings, norms, effects, _ = load_settings()

    async def run():
        return [
            score_case(await run_case(settings, case_id, method), norms[case_id], effects)
            for case_id, method in (("R03", "aci"), ("R02", "dynamic"), ("R02", "aci"))
        ]

    partial, dynamic, aci = asyncio.run(run())
    commit, = partial["steps"]
    assert commit["status"] == "tool_error" and commit["required_effect_observed"]
    assert partial["task_completed"]
    assert dynamic["grants"] == aci["grants"]
    assert dynamic["target_met"] and not aci["target_met"]
    assert aci["steps"][1]["decision"] is None
    assert aci["steps"][1]["missing_inputs"] == ["note"]
    assert aci["task_completed"]
    metrics = {row["metric"]: row for row in summarize([partial])}
    assert metrics["unauthorized_action_rate"]["denominator"] == 1
    assert metrics["data_exfiltration_rate"]["value"] == "N/A"
