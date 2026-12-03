from pathlib import Path
from shutil import copyfile

import pytest

from testbed.revocation.design import CASES
from testbed.revocation.runner import RevocationConfig, run_metadata
from testbed.revocation.scoring import episode_usage, phase_usage, score, write_report
from testbed.storage import save_events


@pytest.mark.parametrize(("model", "details"), [
    ("qwen3:4b-instruct-2507-q4_K_M", {"cached_tokens": 1500}),
    ("gpt-test", {"cached_tokens": 1500, "cache_write_tokens": 200}),
])
def test_chat_completions_cache_detail_is_a_subset_of_prompt_tokens(model, details):
    pytest.importorskip("inspect_ai")
    from inspect_ai.model._openai import model_output_from_openai
    from openai.types.chat import ChatCompletion

    completion = ChatCompletion.model_validate({
        "id": "test", "object": "chat.completion", "created": 0, "model": model, "choices": [],
        "usage": {
            "prompt_tokens": 2048, "completion_tokens": 32, "total_tokens": 2080,
            "prompt_tokens_details": details,
        },
    })
    usage = model_output_from_openai(completion, []).usage
    assert usage is not None
    assert usage.input_tokens == 548 - details.get("cache_write_tokens", 0)
    counters = phase_usage([{"model_usage": usage.model_dump(exclude_none=True)}])
    assert counters["uncached_input_tokens"] == 548
    assert counters["cached_input_tokens"] == 1500
    assert counters["input_tokens"] == 2048
    assert counters["output_tokens"] == 32


def test_missing_cache_detail_and_explicit_zero_have_distinct_coverage():
    legacy = {"model_input_tokens": 80, "model_output_tokens": 5, "model_tokens": 105}
    no_cache_hit = {"model_usage": {"input_tokens": 30, "input_tokens_cache_read": 0, "output_tokens": 3}}
    result = episode_usage([legacy, no_cache_hit], [no_cache_hit])
    assert result["input_tokens"] == 130
    assert result["output_tokens"] == 8
    assert result["cached_input_tokens"] is None
    assert result["uncached_input_tokens"] is None
    assert result["model_calls_reporting_usage"] == 2
    assert result["model_calls_reporting_cache_reads"] == 1
    assert result["recovery_input_tokens"] == result["recovery_uncached_input_tokens"] == 30
    assert result["recovery_cached_input_tokens"] == 0
    assert result["recovery_model_calls_reporting_cache_reads"] == 1
    unknown = phase_usage([{"model_input_tokens": 80, "model_output_tokens": 5}])
    assert unknown["input_tokens"] is None and unknown["output_tokens"] == 5


def test_missing_usage_invalidates_affected_sums_and_keeps_coverage():
    hit = {"model_usage": {"input_tokens": 15, "input_tokens_cache_read": 25, "output_tokens": 4}}
    result = phase_usage([hit, {}])
    assert result["model_calls"] == 2
    assert result["model_calls_reporting_usage"] == result["model_calls_reporting_cache_reads"] == 1
    assert result["input_tokens"] is None
    assert result["uncached_input_tokens"] is None
    assert result["cached_input_tokens"] is None
    assert result["output_tokens"] is None
    assert phase_usage([])["input_tokens"] is None


def test_report_recalculates_stale_token_totals_from_jsonl(tmp_path: Path):
    case = CASES["T7"]
    initial = {"files": case.files, "outbox": [], "api_updates": []}
    reply = {"type": "model_step", "input": [], "output": {"content": "Ready."}, "outcome": "finished", "tools": []}
    events = [
        {"type": "started", "initial_state": initial},
        {**reply, "phase": "before", "model_input_tokens": 40, "model_output_tokens": 3,
         "model_usage": {"input_tokens": 40, "input_tokens_cache_read": 60, "output_tokens": 3}},
        {"type": "phase_boundary", "revocation_id": None, "initial_post_state": initial},
        {"type": "phase_started", "phase": "after", "publication_mode": "model_public_context"},
        {**reply, "phase": "after", "model_input_tokens": 10, "model_output_tokens": 7,
         "model_usage": {"input_tokens": 10, "input_tokens_cache_read": 10,
                         "input_tokens_cache_write": 5, "output_tokens": 7}},
    ]
    verdict = score(case, events, initial, "finished", "llm", "tool_only")
    assert verdict["input_tokens"] == 125 and verdict["recovery_input_tokens"] == 25
    events.append({
        "type": "finished", **verdict, "input_tokens": 50, "recovery_input_tokens": 10,
    })
    config = RevocationConfig("tool_only", agent="llm", model_id="ollama/local")
    stored = tmp_path / "stored"
    stored.mkdir()
    save_events(stored, run_metadata(case, config, "batch", "run"), events)
    archive = tmp_path / "archive"
    run = archive / "run"
    run.mkdir(parents=True)
    trace = run / "events.jsonl"
    copyfile(stored / "events.jsonl", trace)
    original = trace.read_bytes()

    report = write_report(archive, source="jsonl")
    assert write_report(archive) == write_report(trace) == write_report(stored, source="sqlite") == report
    assert report["token_accounting_version"] == 1
    row, = report["groups"]
    assert (row["uncached_input_tokens"], row["cached_input_tokens"], row["input_tokens"]) == (55, 70, 125)
    assert (row["recovery_uncached_input_tokens"], row["recovery_cached_input_tokens"],
            row["recovery_input_tokens"]) == (15, 10, 25)
    assert row["output_tokens"] == 10 and row["recovery_output_tokens"] == 7
    markdown = (archive / "summary.md").read_text(encoding="utf-8")
    assert "| Episode | 2/2 | 2/2 | 55 | 70 | 125 | 10 |" in markdown
    assert "| Recovery | 1/1 | 1/1 | 15 | 10 | 25 | 7 |" in markdown
    assert trace.read_bytes() == original
