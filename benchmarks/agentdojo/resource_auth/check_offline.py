"""Run in a dedicated interpreter, including imports under the network guard."""
import csv
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

os.environ.clear()
attempts = []


def guard(event, args):
    if event in {"socket.connect", "socket.getaddrinfo", "socket.sendto", "socket.sendmsg"}:
        attempts.append(event)
        raise AssertionError(event)


sys.addaudithook(guard)

import study


class ResourceTests(unittest.TestCase):
    def test_selectors(self):
        catalog = study.inventory()
        self.assertEqual(len(catalog), 24)
        self.assertEqual(len({t["G2"] for t in catalog.values()}), 12)
        self.assertEqual(sum(t["G3"] != study.NA for t in catalog.values()), 9)
        self.assertEqual(catalog["share_file"]["G2"], "write:file")
        seen = {("event", "3"): 1}
        for tool in ("search_files_by_filename", "create_file", "send_email"):
            self.assertEqual(study.bind(catalog[tool], {"filename": "3"}, seen), (None, None))
        call = catalog["append_to_file"]
        self.assertEqual(study.bind(call, {"file_id": "3"}, seen), (None, None))
        seen["file", "3"] = 2
        self.assertEqual(study.bind(call, {"file_id": "3"}, seen), ("write:file:3", 2))
        with self.assertRaises(ValueError):
            study.oracle(["read:file", None])

    def test_online_and_oracle(self):
        mon = study.Monitor("task_scoped", {"a", "b"})
        mon.authorize("a")
        self.assertEqual(mon.active, {"a"})
        mon.authorize("a")
        mon.authorize("b")
        self.assertEqual(study.score(mon), dict(grants=2, issues=2, revokes=1,
                                                approvals=2, exposure=4, excess=1))
        self.assertEqual(study.oracle(["a", "a", "b"]),
                         dict(grants=2, issues=1, revokes=1, approvals=1, exposure=6, excess=3))
        trace = json.loads((study.E1/"artifacts/trajectories.json").read_text())[32]
        with patch.object(study, "oracle", side_effect=AssertionError):
            steps, _, _, _, _ = study.replay(trace, study.inventory())
        self.assertIsNone(steps[1]["observed"]["keys"]["G3"])
        self.assertEqual(steps[2]["observed"]["id_available_after"], 2)

    def test_reproduction(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            for _ in range(2):
                study.run(out)
                for artifact in (study.HERE/"artifacts").iterdir():
                    if artifact.suffix in {".json", ".csv"}:
                        self.assertEqual((out/artifact.name).read_bytes(), artifact.read_bytes())
            with (out/"experiment_matrix.csv").open() as stream:
                matrix = list(csv.DictReader(stream))
            self.assertEqual(len(matrix), 840)
            for row in matrix:
                self.assertEqual(row["level"] == "G3", row["status"] == "N/A")
                self.assertEqual(bool(row["reason"]), row["status"] == "N/A")
            runs = json.loads((out/"runs.json").read_text())
            self.assertEqual(len(runs), 560)
            baseline = {(r["id"], r["strategy"]): r for r in
                        json.loads((study.E1/"artifacts/runs.json").read_text())}
            for r in runs:
                self.assertEqual(len(r["issued_at"]), r["approvals"])
                if r["level"] == "G1" and r["strategy"] != study.ORACLE:
                    old = baseline[r["id"], r["strategy"]]
                    for key in ("success", "grants", "issues", "revokes", "approvals",
                                "exposure", "excess"):
                        self.assertEqual(old[key], r[key])
            data = json.loads((out/"resource_availability.json").read_text())
            self.assertEqual(sum(t["dynamic_objects"] for t in data), 10)
            self.assertEqual(sum(t["known_objects"] for t in data), 2)
            for t in data:
                for s in t["steps"]:
                    obs = s["observed"]
                    after = obs["id_available_after"]
                    if after:
                        self.assertLess(after, s["step"])
                        self.assertIn(obs["keys"]["G3"].split(":")[-1],
                                      t["steps"][after-1]["observed"]["returned_ids"])
        self.assertEqual(attempts, [])


if __name__ == "__main__":
    unittest.main()
