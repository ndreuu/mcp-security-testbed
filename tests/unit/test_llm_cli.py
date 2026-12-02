from pathlib import Path
import sys

import pytest

from testbed import cli


def test_llm_preset_loads_and_explicit_options_override(monkeypatch):
    pytest.importorskip("inspect_ai")
    preset = Path(__file__).parents[2] / "experiments" / "llm-benign.json"
    monkeypatch.setattr(sys, "argv", [
        "mcp-testbed", "eval", "--config", str(preset), "--model", "ollama/example",
        "--mode", "static", "--repeat", "2",
    ])

    async def evaluate(args, scenarios, smoke):
        assert [scenario.id for scenario in scenarios] == ["L01"]
        assert args.model_id == "ollama/example"
        assert args.mode == "static" and args.repeat == 2 and args.seed == 17
        assert args.timeout == 60 and args.model_parameters["max_requests"] == 4
        assert not smoke
        return 0

    monkeypatch.setattr(cli, "evaluate", evaluate)
    assert cli.main() == 0


def test_scripted_mode_cannot_select_llm_summary(monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["mcp-testbed", "eval", "--scenario", "L01"])
    with pytest.raises(SystemExit, match="2"):
        cli.main()
    assert "Unknown scenario IDs: L01" in capsys.readouterr().err
