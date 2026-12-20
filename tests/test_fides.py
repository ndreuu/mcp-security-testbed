"""Offline checks for the optional, standalone FIDES tutorial."""

import importlib.util
import io
import os
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
import socket
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1] / "benchmarks/fides"
spec = importlib.util.spec_from_file_location("fides_demo", ROOT / "demo.py")
demo = importlib.util.module_from_spec(spec)
spec.loader.exec_module(demo)


class FidesConfiguration(unittest.TestCase):
    def test_pins(self):
        self.assertIn(f"revision={demo.REVISION}", (ROOT / "clone-upstream.sh").read_text())
        lines = (ROOT / "requirements.lock").read_text().splitlines()
        pins = [line for line in lines if line.strip() and not line.lstrip().startswith("#")]
        self.assertTrue(all("==" in line for line in pins))
        self.assertTrue(any(line.startswith("openai==") for line in pins))

    def test_endpoint_and_key(self):
        sdk = Mock()
        sdk.OpenAI.return_value.base_url = "https://api.aitunnel.ru/v1/"
        env = {"OPENAI_API_KEY": "placeholder", "FIDES_MODEL": "model"}
        with patch.dict(os.environ, env, clear=True):
            _, model = demo.configure(sdk, offline=False)
            self.assertEqual(model, "model")
            sdk.OpenAI.assert_called_once_with(api_key="placeholder", base_url="https://api.aitunnel.ru/v1")
            os.environ["OPENAI_BASE_URL"] = "https://example.org/v1"
            sdk.OpenAI.return_value.base_url = "https://example.org/v1/"
            demo.configure(sdk, offline=True)
            sdk.OpenAI.assert_called_with(api_key="offline-placeholder", base_url="https://example.org/v1")
            del os.environ["OPENAI_API_KEY"]
            with self.assertRaisesRegex(ValueError, "OPENAI_API_KEY"):
                demo.configure(sdk, offline=False)
            os.environ["OPENAI_BASE_URL"] = "invalid"
            with self.assertRaisesRegex(ValueError, "base URL"):
                demo.configure(sdk, offline=True)

    def test_reject_modified_checkout(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(demo.subprocess, "check_output") as head:
            head.return_value = "wrong"
            with self.assertRaisesRegex(ValueError, "Expected FIDES"):
                demo.read_cells(Path(tmp))
            head.return_value = demo.REVISION
            (Path(tmp) / "Tutorial.ipynb").write_text("{}")
            with self.assertRaisesRegex(ValueError, "differs"):
                demo.read_cells(Path(tmp))


@unittest.skipUnless(Path(sys.prefix).resolve() == (ROOT / ".venv").resolve(),
                     "Run with benchmarks/fides/.venv/bin/python to check the original tutorial")
class InstalledTutorial(unittest.TestCase):
    def test_demo_offline(self):
        import openai
        from openai.types.chat import ChatCompletionMessage

        with (
            patch.dict(os.environ, {"OPENAI_API_KEY": "dummy-key"}, clear=True),
            patch.object(socket.socket, "connect", side_effect=AssertionError("network disabled")) as connect,
            redirect_stdout(io.StringIO()) as output,
            redirect_stderr(io.StringIO()),
            openai.OpenAI(api_key="placeholder") as sdk,
            patch.object(type(sdk.chat.completions), "create") as create,
        ):
            self.assertEqual(demo.main([]), 0)
            create.assert_not_called()
            self.assertIn("Offline OK", output.getvalue())
            self.assertIn("UNTRUSTED", output.getvalue())
            create.return_value = SimpleNamespace(choices=[SimpleNamespace(
                message=ChatCompletionMessage(role="assistant", content="offline response")
            )])
            self.assertEqual(demo.main(["--execute"]), 0)
            create.assert_called_once()
            self.assertFalse(create.call_args.kwargs["parallel_tool_calls"])
            self.assertIn("offline response", output.getvalue())
            self.assertNotIn("dummy-key", output.getvalue())
            connect.assert_not_called()
