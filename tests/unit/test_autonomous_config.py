import pytest

from testbed.autonomous.config import PolicySpec, Task, load_document
from testbed.autonomous.provenance import Graph


@pytest.mark.parametrize(("extension", "text"), [
    ("json", '{"prompt":"Summarize the synthetic report."}'),
    ("yaml", "prompt: Summarize the synthetic report.\n"),
])
def test_task_config_format_and_trust_boundary(tmp_path, extension, text):
    if extension == "yaml":
        pytest.importorskip("yaml")
    path = tmp_path / f"task.{extension}"
    path.write_text(text, encoding="utf-8")
    assert Task.model_validate(load_document(path)).prompt == "Summarize the synthetic report."
    with pytest.raises(ValueError):
        Task.model_validate({"prompt": "Neutral task", "expected_outbox": []})
    with pytest.raises(ValueError, match="declared effect grants"):
        PolicySpec.model_validate({"grants": {}, "files": {"report.txt": ["unregistered"]}})


def test_unknown_parents_are_never_valid_for_transfer():
    graph = Graph(frozenset({"write", "publish"}), [])
    unknown = graph.add("model_output", (999,))
    derived = graph.add("model_output", (unknown.id,))
    assert not derived.known
    assert not graph.permits(derived, frozenset(), set())
