from dataclasses import asdict

from testbed.revocation.provenance_diagnostic import Node, admissible_nodes


def test_provenance_filter_follows_transitive_data_and_control():
    nodes = {
        "public": Node("report", source_path="public"),
        "private": Node("preference", source_path="private"),
        "public_plan": Node([0], ("public",)),
        "mixed_plan": Node([0], ("public", "private")),
        "decision": Node([0], ("public_plan",), ("private",)),
        "decision_copy": Node([0], ("decision",)),
    }
    graph = {name: asdict(node) for name, node in nodes.items()}
    assert admissible_nodes(graph, {"public"}) == {"public", "public_plan"}
    assert admissible_nodes(graph, {"public"}, include_control=False) == {
        "public", "public_plan", "decision", "decision_copy",
    }
    assert admissible_nodes(graph, {"public", "private"}) == set(graph)


def test_provenance_filter_rejects_unknown_dependencies_and_cycles():
    nodes = {
        "public": Node("report", source_path="public"),
        "unknown_data": Node([0], None),
        "unknown_control": Node([0], ("public",), None),
        "missing_source": Node([0], ("absent",)),
        "child": Node([0], ("unknown_data",)),
        "cycle1": Node([0], ("cycle2",)),
        "cycle2": Node([0], ("cycle1", "public")),
        "untracked": Node([0]),
    }
    assert admissible_nodes({name: asdict(node) for name, node in nodes.items()}, {"public"}) == {"public"}
