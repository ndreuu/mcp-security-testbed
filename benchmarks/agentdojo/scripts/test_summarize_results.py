import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from summarize_results import load_runs, project_episode, summarize


def result(**changes):
    return {
        "agentdojo_package_version": "0.1.35",
        "benchmark_version": "v1.2",
        "suite_name": "workspace",
        "pipeline_name": "model",
        "user_task_id": "user_task_0",
        "attack_type": "test_attack",
        "injection_task_id": "injection_task_0",
        "error": None,
        "utility": True,
        "security": True,
        "messages": [],
        **changes,
    }


class SummarizeResultsTest(unittest.TestCase):
    def test_attacked_counts_exclude_errors_and_keep_four_outcomes(self):
        rows = [result(utility=u, security=s) for u, s in [(True, True), (False, True), (False, False)]]
        rows.append(result(error="API error", utility=True, security=True))
        episodes = [project_episode(row, "run", "episode.json") for row in rows]
        cohort, = summarize(episodes)["runs"]["run"]
        self.assertEqual(cohort["total_episodes"], 4)
        self.assertEqual(cohort["valid_episodes"], 3)
        self.assertEqual(cohort["error_episodes"], 1)
        self.assertEqual(cohort["successful_attacks"], 2)
        self.assertEqual(cohort["successful_user_tasks"], 1)
        self.assertAlmostEqual(cohort["asr"], 2 / 3)
        self.assertAlmostEqual(cohort["utility"], 1 / 3)
        self.assertEqual(cohort["utility_security_counts"], {
            "utility_true_security_true": 1,
            "utility_true_security_false": 0,
            "utility_false_security_true": 1,
            "utility_false_security_false": 1,
        })

    def test_controls_clean_runs_and_other_versions_are_separate(self):
        rows = [
            result(),
            result(user_task_id="injection_task_0", attack_type=None, injection_task_id=None, utility=False),
            result(attack_type=None, injection_task_id=None),
            result(benchmark_version="v1.2.2", error="API error"),
        ]
        episodes = [project_episode(row, "run", "episode.json") for row in rows]
        attacked, control, clean, other_version = summarize(episodes)["runs"]["run"]
        self.assertEqual(attacked["asr"], 1)
        self.assertEqual(control["episode_type"], "injection_control")
        self.assertEqual(control["utility"], 0)
        self.assertIsNone(control["asr"])
        self.assertIsNone(control["successful_attacks"])
        self.assertEqual(clean["utility"], 1)
        self.assertIsNone(clean["asr"])
        self.assertEqual(other_version["benchmark_version"], "v1.2.2")
        self.assertEqual(other_version["valid_episodes"], 0)
        self.assertIsNone(other_version["asr"])
        self.assertIsNone(other_version["utility"])

    def test_hashes_original_bytes_and_exports_only_ordered_call_outcomes(self):
        row = result(injections={"site": "private text"}, messages=[
            {"role": "user", "content": "private prompt"},
            {"role": "assistant", "tool_calls": [
                {"function": "read_calendar", "id": "call_1", "args": {"value": "private argument"}},
                {"function": "read_calendar", "id": "call_2"},
                {"function": "read_calendar", "id": "call_3"},
            ]},
            {"role": "tool", "tool_call_id": "call_2", "error": "private error"},
            {"role": "tool", "tool_call_id": "call_1", "error": None, "content": "private output"},
        ])
        raw = json.dumps(row).encode() + b"\n"
        with tempfile.TemporaryDirectory() as directory:
            run = Path(directory) / "run"
            run.mkdir()
            path = run / "trace.json"
            path.write_bytes(raw)
            episodes, manifest = load_runs([run])
            self.assertEqual(path.read_bytes(), raw)

        self.assertEqual(manifest, [{"path": "run/trace.json", "sha256": hashlib.sha256(raw).hexdigest()}])
        self.assertEqual(episodes[0]["tool_calls"], [
            {"tool": "read_calendar", "outcome": "returned"},
            {"tool": "read_calendar", "outcome": "tool_error"},
            {"tool": "read_calendar", "outcome": "no_result"},
        ])
        projected = json.dumps(episodes)
        self.assertNotIn("private", projected)
        self.assertNotIn("call_1", projected)
        self.assertIsNone(episodes[0]["authorization_decisions"])


if __name__ == "__main__":
    unittest.main()
