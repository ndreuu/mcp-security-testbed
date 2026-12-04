import pytest

from testbed.context_isolation.design import DISPLAY, PUBLISH
from testbed.context_isolation.lineage import Lineage, SourceAuthority, isolation_scope


def test_transitive_read_and_model_dependencies_cannot_widen_authority():
    graph = Lineage()
    private = SourceAuthority("notice.txt", "old-grant", "version-a", frozenset({DISPLAY}), 1)
    public = SourceAuthority("inventory.txt", "public-grant", "version-b", frozenset({DISPLAY, PUBLISH}), 3)
    private_read = graph.add("read", origin=private)
    selection = graph.add("model_output", [private_read.id])
    controlled_read = graph.add("read", [selection.id], origin=public)
    derived = graph.add("model_output", [controlled_read.id])
    assert derived.sources == {public, private}
    assert graph.permits([derived.id], frozenset({DISPLAY}), {"old-grant", "public-grant"})
    assert not graph.permits([derived.id], frozenset({PUBLISH}), {"old-grant", "public-grant"})
    assert not graph.permits([derived.id], frozenset({DISPLAY}), {"new-grant", "public-grant"})
    assert isolation_scope("adaptive_context_isolation", frozenset({DISPLAY, PUBLISH}), derived.sources) == {DISPLAY}
    assert isolation_scope("adaptive_context_isolation", frozenset({DISPLAY}), derived.sources) is None
    with pytest.raises(KeyError):
        graph.add("model_output", [999])
