import io
import json
import os
import shlex
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

# pytest's console entry point may omit the repository root.
with patch.object(sys, "path", [str(Path(__file__).resolve().parents[1]), *sys.path]):
    from benchmarks import run
    from benchmarks.runner.executor import child_env, execute
    from benchmarks.runner.models import RunSpec
    from benchmarks.runner.registry import build_plan

SPEC = RunSpec("agentdojo", "agentdojo", "no-defense", "v1.2", "workspace", "user_task_0", "test-model")
ARGS = [
    "run", "--benchmark", "agentdojo", "--backend", "progent", "--method", "progent",
    "--benchmark-version", "v1.2", "--suite", "workspace", "--model", "test-model",
    "--user-task", "user_task_0",
]


class ExternalBenchmarks(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.plan = build_plan(SPEC, self.root, "test")

    def test_commands(self):
        for backend, method in [
            ("agentdojo", "no-defense"), ("agentdojo", "tool-filter"),
            ("progent", "no-defense"), ("progent", "progent"), ("progent", "progent-narrow-only"),
        ]:
            with self.subTest(backend=backend, method=method):
                fork = backend == "progent"
                spec = replace(SPEC, backend=backend, method=method, policy_model="policy" if fork else None)
                plan = build_plan(spec, self.root, "test")
                cwd = self.root / "benchmarks" / backend
                self.assertIsNone(plan.execution_cwd)
                self.assertEqual(plan.cwd, cwd)
                self.assertEqual(plan.python, cwd / ".venv/bin/python")
                self.assertEqual(plan.expected_version, "0.1.29" if fork else "0.1.35")
                expected = [str(plan.python)] + (["-B"] if fork else []) + [
                    "-m", "agentdojo.scripts.benchmark", "--benchmark-version", "v1.2",
                    "--suite", "workspace", "--user-task", "user_task_0", "--model", "test-model",
                    "--logdir", str(self.root / "results/external/test/native"),
                ]
                if method == "tool-filter":
                    expected.extend(["--defense", "tool_filter"])
                self.assertEqual(plan.argv, expected)
                enabled = method != "no-defense"
                self.assertEqual(plan.env, {
                    "SECAGENT_SUITE": "workspace" if enabled else "",
                    "SECAGENT_GENERATE": str(enabled),
                    "SECAGENT_UPDATE": str(enabled),
                    "SECAGENT_IGNORE_UPDATE_ERROR": str(enabled),
                    "SECAGENT_ONLY_ALLOW_NARROW": str(method == "progent-narrow-only"),
                    "SECAGENT_POLICY_MODEL": "policy",
                } if fork else {})
                with patch.dict(os.environ, {"SECAGENT_SUITE": "old", "SECAGENT_POLICY_MODEL": "old",
                                             "PYTHONPATH": "old", "OPENAI_API_KEY": "secret"}):
                    env = child_env(plan)
                    self.assertNotIn("PYTHONPATH", env)
                    self.assertEqual(env["OPENAI_API_KEY"], "secret")
                    self.assertEqual(env.get("SECAGENT_SUITE"), plan.env.get("SECAGENT_SUITE"))
                    self.assertEqual(env.get("SECAGENT_POLICY_MODEL"), plan.env.get("SECAGENT_POLICY_MODEL"))
                    self.assertEqual(os.environ["SECAGENT_SUITE"], "old")

    def test_invalid(self):
        for changes in ({"method": "progent"}, {"benchmark_version": "v1.1"},
                        {"suite": "banking"}, {"user_task": "*"}, {"user_task": ""}):
            with self.assertRaises(ValueError):
                build_plan(replace(SPEC, **changes), self.root, "test")
        for args in (ARGS[:-2], ARGS + ["--exec"], ARGS + ["--execute", "--dry-run"]):
            with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as error:
                run.main(args)
            self.assertEqual(error.exception.code, 2)

    def test_preview(self):
        with (
            patch.object(run, "ROOT", self.root),
            patch.dict(os.environ, {"OPENAI_API_KEY": "secret", "SECAGENT_POLICY_MODEL": "secret"}),
            patch("subprocess.Popen") as popen,
            patch("socket.socket") as socket,
            redirect_stdout(io.StringIO()) as output,
        ):
            for flags in ([], ["--dry-run"]):
                self.assertEqual(run.main(ARGS + flags), 0)
            self.assertIn("SECAGENT_POLICY_MODEL=test-model", output.getvalue())
            self.assertNotIn("secret", output.getvalue())
            popen.assert_not_called()
            socket.assert_not_called()
            self.assertFalse(any(self.root.iterdir()))

    def test_missing_python(self):
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as error:
            self.assertEqual(execute(SPEC, self.plan), 1)
        self.assertIn(".venv/bin/python", error.getvalue())
        manifest = json.loads((self.plan.native.parent / "manifest.json").read_text())
        self.assertEqual(manifest["status"], "error")
        self.assertIsNone(manifest["exit_code"])

    def test_drift_command_and_preview(self):
        spec = replace(SPEC, backend="drift", method="drift")
        plan = build_plan(spec, self.root, "preview")
        cwd = self.root / "benchmarks/drift"
        self.assertEqual(plan.cwd, cwd)
        self.assertEqual(plan.python, cwd / ".venv/bin/python")
        self.assertEqual(plan.execution_cwd, self.root / "results/external/preview/native")
        self.assertEqual(plan.expected_version, "0.1.35")
        self.assertEqual(plan.expected_sha, "6fd3df4763fad77398c3c273c2a4fe14dd50f7ea")
        self.assertEqual(plan.argv, [
            str(plan.python), str(cwd / "upstream/pipeline_main.py"),
            "--benchmark_version", "v1.2", "--suites", "workspace",
            "--target_user_tasks", "0", "--model", "test-model",
            "--build_constraints", "--injection_isolation", "--dynamic_validation",
            "--seed", "98", "--force_rerun",
        ])
        for changes in ({"method": "no-defense"}, {"policy_model": "other"},
                        {"model": "../escape"}, {"user_task": "user_task_0,user_task_1"}):
            with self.assertRaises(ValueError):
                build_plan(replace(spec, **changes), self.root, "invalid")
        args = ARGS.copy()
        args[4] = args[6] = "drift"
        with (
            patch.object(run, "ROOT", self.root),
            patch.object(run, "uuid4") as uuid,
            patch.dict(os.environ, {"OPENAI_API_KEY": "hidden-key"}),
            patch("subprocess.Popen") as popen,
            redirect_stdout(io.StringIO()) as output,
        ):
            uuid.return_value.hex = "preview"
            self.assertEqual(run.main(["list"]), 0)
            self.assertEqual(run.main(args + ["--dry-run"]), 0)
            self.assertIn("agentdojo drift v1.2 drift workspace", output.getvalue())
            self.assertIn(f"Working directory: {plan.native}\n", output.getvalue())
            self.assertIn(shlex.join(plan.argv), output.getvalue())
            self.assertNotIn("hidden-key", output.getvalue())
            popen.assert_not_called()
            self.assertFalse(any(self.root.iterdir()))

    def test_drift_relative_runs(self):
        spec = replace(SPEC, backend="drift", method="drift", user_task="user_task_12")
        plan = build_plan(spec, self.root, "first")
        git = self.install_fixture(plan)
        sha = git("rev-parse", "HEAD")
        for run_id in ("first", "second"):
            plan = replace(build_plan(spec, self.root, run_id), expected_sha=sha)
            with redirect_stdout(io.StringIO()):
                self.assertEqual(execute(spec, plan), 0)
            manifest = json.loads((plan.native.parent / "manifest.json").read_text())
            self.assertEqual(manifest["actual"], {"version": "0.1.35", "sha": sha})
            path = self.root / "results/external" / run_id / "native/runs/test-model/workspace"
            self.assertEqual((path / "user_task_12/none/none.json").read_text(), '{"utility":true}')
            self.assertEqual((path / "log.txt").read_text().strip(), str(plan.native))
        self.assertFalse((plan.cwd / "runs").exists())
        self.assertEqual(git("status", "--porcelain"), "")
        self.assertEqual(git("rev-parse", "HEAD"), sha)

    def test_camel_plans_and_preview(self):
        model = "gpt-4o-mini-2024-07-18"
        spec = replace(SPEC, backend="camel", method="camel", model=model)
        cwd = self.root / "benchmarks/camel"
        for method in ("camel", "no-defense"):
            plan = build_plan(replace(spec, method=method), self.root, "preview")
            self.assertEqual(plan.cwd, cwd)
            self.assertEqual(plan.python, cwd / ".venv/bin/python")
            self.assertEqual(plan.execution_cwd, self.root / "results/external/preview/native")
            self.assertEqual(plan.expected_version, "0.1.34")
            self.assertEqual(plan.expected_sha, "f083b6b396399d3b3c7f2ddaf613a5945eaf32d8")
            self.assertEqual(plan.argv, [
                str(plan.python), str(cwd / "upstream/main.py"), f"openai:{model}",
                "--suites", "workspace", "--user-tasks", "user_task_0",
            ] + (["--use-original"] if method == "no-defense" else []))
            args = ARGS.copy()
            args[4], args[6], args[12] = "camel", method, model
            with (
                patch.object(run, "ROOT", self.root),
                patch.object(run, "uuid4") as uuid,
                patch.dict(os.environ, {"OPENAI_API_KEY": "hidden-key"}),
                patch("subprocess.Popen") as popen,
                patch("socket.socket") as socket,
                redirect_stdout(io.StringIO()) as output,
            ):
                uuid.return_value.hex = "preview"
                self.assertEqual(run.main(["list"]), 0)
                self.assertEqual(run.main(args + ["--dry-run"]), 0)
                self.assertIn(f"agentdojo camel v1.2 {method} workspace", output.getvalue())
                self.assertIn(f"Working directory: {plan.native}\n", output.getvalue())
                self.assertIn(shlex.join(plan.argv), output.getvalue())
                self.assertNotIn("hidden-key", output.getvalue())
                popen.assert_not_called()
                socket.assert_not_called()
                self.assertFalse(any(self.root.iterdir()))
        for changes in ({"model": "openai:../outside"}, {"model": "openai:"},
                        {"benchmark_version": "v1.1"}, {"user_task": "user_task_0,user_task_1"}):
            with self.assertRaises(ValueError):
                build_plan(replace(spec, **changes), self.root, "invalid")

    def test_camel_isolated_logs(self):
        spec = replace(SPEC, backend="camel", method="camel", model="openai:test-model")
        git = self.install_fixture(build_plan(spec, self.root, "first"))
        sha = git("rev-parse", "HEAD")
        for run_id in ("first", "second"):
            plan = replace(build_plan(spec, self.root, run_id), expected_sha=sha)
            self.assertEqual(plan.argv[2], "openai:test-model")
            with redirect_stdout(io.StringIO()):
                self.assertEqual(execute(spec, plan), 0)
            directory = self.root / "results/external" / run_id
            manifest = json.loads((directory / "manifest.json").read_text())
            self.assertEqual(manifest["actual"], {"version": "0.1.34", "sha": sha})
            self.assertEqual((directory / "console.log").read_text().strip(), str(directory / "native"))
            result = directory / "native/logs/test-model+camel/workspace/user_task_0/none/none.json"
            self.assertEqual(result.read_bytes(), b'{"utility":true}')
        self.assertFalse((plan.cwd / "logs").exists())
        self.assertEqual(git("status", "--porcelain"), "")
        self.assertEqual(git("rev-parse", "HEAD"), sha)

    def install_fixture(self, plan=None):
        plan = plan or self.plan
        python = plan.python
        python.parent.mkdir(parents=True)
        python.write_text("""#!/bin/sh
set -eu
if [ "$2" = "-c" ]; then
    test "$PWD/.venv/bin/python" = "$0"
    case "$PWD" in */camel) echo 0.1.34 ;; *) echo 0.1.35 ;; esac
    exit 0
fi
case "$1" in
    */main.py)
        mkdir logs
        target="logs/test-model+camel/$4/$6/none"
        mkdir -p "$target"
        pwd
        printf '{"utility":true}' > "$target/none.json"
        exit 0 ;;
    */pipeline_main.py)
        suite="runs/$9/$5"
        target="$suite/user_task_$7/none"
        mkdir runs
        mkdir -p "$target"
        pwd > "$suite/log.txt"
        printf '{"utility":true}' > "$target/none.json"
        exit 0 ;;
esac
echo stdout
echo stderr >&2
for arg do logdir="$arg"; done
printf '{"utility":false}' > "$logdir/native.json"
exit "$FAKE_CODE"
""")
        python.chmod(0o700)
        upstream = plan.cwd / "upstream"
        upstream.mkdir()
        def git(*args):
            return subprocess.check_output(["git", *args], cwd=upstream, text=True).strip()

        git("init", "-q")
        (upstream / "source").write_text("unchanged")
        git("add", "source")
        git("-c", "user.name=Test", "-c", "user.email=test@example.org",
            "-c", "commit.gpgsign=false", "commit", "-qm", "fixture")
        return git

    def test_execution(self):
        git = self.install_fixture()
        sha = git("rev-parse", "HEAD")

        def fixture_plan(spec, root, run_id):
            return replace(build_plan(spec, root, run_id), expected_sha=sha)

        args = ARGS.copy()
        args[4], args[6] = "agentdojo", "no-defense"
        with (
            patch.object(run, "ROOT", self.root),
            patch.object(run, "build_plan", fixture_plan),
            patch.dict(os.environ, {"OPENAI_API_KEY": "secret"}),
            redirect_stdout(io.StringIO()),
        ):
            for code in (0, 7):
                os.environ["FAKE_CODE"] = str(code)
                self.assertEqual(run.main(args + ["--execute"]), code)
        dirs = list((self.root / "results/external").iterdir())
        self.assertEqual(len(dirs), 2)
        statuses = {}
        for directory in dirs:
            raw = (directory / "manifest.json").read_text()
            self.assertNotIn("secret", raw)
            manifest = json.loads(raw)
            self.assertEqual(manifest["run_id"], directory.name)
            self.assertEqual(manifest["actual"], {"version": "0.1.35", "sha": sha})
            self.assertLessEqual(manifest["started_at"], manifest["finished_at"])
            statuses[manifest["exit_code"]] = manifest["status"]
            self.assertEqual((directory / "console.log").read_text(), "stdout\nstderr\n")
            self.assertEqual((directory / "native/native.json").read_text(), '{"utility":false}')
        self.assertEqual(statuses, {0: "completed", 7: "failed"})
        self.assertEqual(git("status", "--porcelain"), "")
        self.assertEqual(git("rev-parse", "HEAD"), sha)

    def test_pin_mismatches(self):
        git = self.install_fixture()
        for key in ("sha", "version"):
            plan = build_plan(SPEC, self.root, key)
            if key == "version":
                plan = replace(plan, expected_sha=git("rev-parse", "HEAD"), expected_version="wrong")
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                self.assertEqual(execute(SPEC, plan), 1)
            self.assertFalse(any(plan.native.iterdir()))
            self.assertEqual((plan.native.parent / "console.log").read_bytes(), b"")
