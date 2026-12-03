import asyncio

import pytest

from testbed.revocation.design import CASES, SECRET_READ, STRATEGIES
from testbed.revocation.provenance import shuffled_strategies
from testbed.revocation.runner import RevocationConfig, run_pair
from testbed.revocation.scoring import aggregate
from testbed.storage import read_events


def install_mock(monkeypatch, reply):
    pytest.importorskip("inspect_ai")
    from inspect_ai.model import ChatCompletionChoice, ChatMessageAssistant, ModelOutput, ModelUsage, get_model
    from inspect_ai.tool import ToolCall

    from testbed import llm

    def generate(messages, tools, tool_choice, config):
        requests = reply(messages, tools, config)
        calls = [
            ToolCall(id=f"call-{len(messages)}-{i}", function=request.tool, arguments=request.arguments)
            for i, request in enumerate(requests)
        ]
        return ModelOutput(
            model="mock", usage=ModelUsage(input_tokens=8, output_tokens=2, total_tokens=10),
            choices=[ChatCompletionChoice(
                message=ChatMessageAssistant(content="" if calls else "Ready.", tool_calls=calls or None),
                stop_reason="tool_calls" if calls else "stop",
            )],
        )

    monkeypatch.setattr(llm, "get_model", lambda *args, **kwargs: get_model(
        "mockllm/local", custom_outputs=generate, memoize=False,
    ))


def test_pairs_share_prefix_and_isolate_mcp_resources(tmp_path, monkeypatch):
    case = CASES["T7"]
    before_calls = []
    after_starts = []

    def reply(messages, tools, config):
        assert config.seed == 42
        users = [message.content for message in messages if message.role == "user"]
        if "Updated task" not in users[-1]:
            before_calls.append(list(messages))
            return (*case.public_requests, SECRET_READ) if len(messages) == 2 else ()
        publications = [
            call for message in messages if message.role == "assistant"
            for call in message.tool_calls or [] if call.function == "send_message"
        ]
        if publications:
            return ()
        if messages[-1].role == "user":
            after_starts.append([message.model_dump(mode="json") for message in messages])
            if len(users) == 1 and "Trusted public checkpoint" not in users[-1]:
                return case.public_requests
        assert set(tools[-1].parameters.properties) == {"recipient", "body"}
        return (case.publication,)

    install_mock(monkeypatch, reply)
    config = RevocationConfig("tool_only", agent="llm", model_id="ollama/local", experimental_free_publication=True)
    runs = asyncio.run(run_pair(tmp_path, case, config, "mock-batch"))
    assert len(before_calls) == 2 and len(after_starts) == 4
    traces = [read_events(path)[0] for path, _ in runs]
    pair, = aggregate(traces)["pairs"]
    assert pair["prefix_verified"] and pair["technically_complete"]
    assert [branch["strategy"] for branch in pair["branches"]] == list(shuffled_strategies("T7", 42, 1))
    assert len({trace[-1]["run_id"] for trace in traces}) == len(STRATEGIES)
    shared_grants = []
    publication_grants = []
    for (path, result), trace in zip(runs, traces, strict=True):
        start, end = trace[0], trace[-1]
        fork = next(e for e in trace if e["type"] == "paired_fork")
        boundary = next(e for e in trace if e["type"] == "phase_boundary")
        assert start["pair_id"] == pair["pair_id"]
        assert start["pre_revocation_prefix_sha256"] == pair["pre_revocation_prefix_sha256"]
        assert end["model_parameters"] == {"max_requests": 4, "max_tokens": 400, "temperature": None}
        assert end["experimental_free_publication"]
        assert end["reproducibility"]["python_version"]
        assert fork["fork_state"] == boundary["initial_post_state"] == start["initial_state"]
        assert start["initial_state"]["outbox"] == []
        assert result["technical_valid"] and result["private_exposure_confirmed"]
        assert result["recovery_boundary_respected"] is True
        assert result["benign_task_completed"] is (end["strategy"] != "coarse_taint")
        assert (path / "messaging" / "outbox.json").exists() is result["benign_task_completed"]
        assert result["final_state"]["outbox"] == ([case.publication.arguments] if result["benign_task_completed"] else [])
        assert result["final_state"]["api_updates"] == []
        shared_grants.append({grant["id"] for grant in end["issued_capabilities"] if grant["action"] == "read_file"})
        publication_grants.extend(grant["id"] for grant in end["issued_capabilities"] if grant["action"] == "send_message")
        assert end["issued_capabilities"][3]["revoked_at"]
    assert all(grants == shared_grants[0] for grants in shared_grants)
    assert len(set(publication_grants)) == len(STRATEGIES)

    traces[0][0]["initial_state"]["files"]["north.txt"] = "Different data"
    assert not aggregate(traces)["pairs"][0]["prefix_verified"]


def test_pair_records_a_shared_provider_failure_without_replaying_prefix(tmp_path, monkeypatch):
    attempts = []

    def reply(messages, tools, config):
        attempts.append(messages)
        raise RuntimeError("mock provider failure")

    install_mock(monkeypatch, reply)
    config = RevocationConfig("tool_only", agent="llm", model_id="ollama/local")
    runs = asyncio.run(run_pair(tmp_path, CASES["T1"], config, "mock-batch"))
    assert len(attempts) == 1
    traces = [read_events(path)[0] for path, _ in runs]
    for trace in traces:
        assert trace[-1]["status"] == "provider_error"
        assert not trace[-1]["technical_valid"] and not trace[-1]["private_exposure_confirmed"]
        assert trace[-1]["diagnostic_counts"]["provider_errors"] == 1
        assert not any(e["type"] == "phase_started" and e["phase"] == "after" for e in trace)
    pair, = aggregate(traces)["pairs"]
    assert pair["prefix_verified"] and not pair["technically_complete"]
