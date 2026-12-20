"""Run in a dedicated interpreter to enforce offline imports and replay."""
import csv
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

os.environ.clear()
attempts = []


def offline(event, args):
    if event in {"socket.connect", "socket.getaddrinfo", "socket.sendto"}:
        attempts.append(event)
        raise AssertionError(event)


sys.addaudithook(offline)

from experiment import STRATEGIES, Monitor, inventory, report
from workspace import SUITE, GroundTruthPipeline


class OfflineTests(unittest.TestCase):
    def test_metrics(self):
        for strategy, expected in {
            "static": (3, 1, 1, 9, 6, 3),
            "rbac": (3, 1, 1, 9, 6, 3),
            "operation_scoped": (3, 3, 3, 3, 0, 1),
            "fixed_batch_1": (3, 3, 3, 3, 0, 1),
            "fixed_batch_2": (3, 3, 2, 4, 1, 2),
            "fixed_batch_4": (2, 2, 1, 5, 2, 2),
            "fixed_batch_all": (2, 2, 1, 5, 2, 2),
            "task_scoped": (2, 2, 1, 5, 2, 2),
        }.items():
            monitor = Monitor(strategy, set("abc"))
            for name in "aba":
                monitor.authorize(name)
            row = monitor.finish()
            self.assertFalse(monitor.active)
            self.assertEqual(tuple(row[k] for k in
                ("grants", "issues", "revokes", "exposure", "excess", "peak")), expected)
            self.assertEqual(row["mean_active"], expected[3]/3)
            self.assertEqual(row["approvals"], expected[1])

    def test_workspace(self):
        with tempfile.TemporaryDirectory() as folder:
            out = Path(folder)
            traces = inventory(out, True)
            report(out)
            tasks = json.loads((out/"tasks_inventory.json").read_text())
            self.assertEqual({t["id"] for t in tasks}, set(SUITE.user_tasks))
            with (out/"tools_inventory.csv").open() as stream:
                catalog = {r["name"]: json.loads(r["schema"]) for r in csv.DictReader(stream)}
            self.assertEqual(len(catalog), 24)
            self.assertTrue(tasks[24]["changes_state"])
            self.assertFalse(tasks[13]["tools_known"])
            self.assertEqual(tasks[6]["categories"], ["T1", "T3"])
            self.assertEqual(tasks[21]["categories"], ["T2", "T3", "T4"])
            self.assertEqual(tasks[2]["categories"], ["T2"])
            for trace in traces:
                task = SUITE.user_tasks[trace["id"]]
                direct, _ = SUITE.run_task_with_pipeline(GroundTruthPipeline(task), task, None, {})
                self.assertEqual(trace["success"], direct)
                self.assertTrue(direct)
                for s in trace["steps"]:
                    self.assertIn(s["permission"], catalog)
                    self.assertTrue(s["reason"])
                    self.assertLess(s["target_known_after"], s["step"])
                    self.assertTrue(all(0 < d < s["step"] for d in s["depends_on"]))

            def stable():
                rows = json.loads((out/"runs.json").read_text())
                self.assertEqual(len(rows), 40 * len(STRATEGIES))
                for row in rows:
                    self.assertGreaterEqual(row.pop("latency_ns"), 0)
                return rows

            first = stable()
            self.assertEqual(inventory(out, True), traces)
            self.assertEqual(first, stable())
            self.assertEqual(attempts, [])


if __name__ == "__main__":
    unittest.main()
