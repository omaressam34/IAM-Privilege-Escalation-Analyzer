from iam_pe.evaluator import Decision, Effect
from iam_pe.graph import Edge, Step, find_paths


def _edge(src: str, dst: str, rule: str = "TEST-RULE") -> Edge:
    step = Step("test:Action", "*", Decision(Effect.ALLOW, "allowed"), "")
    return Edge(src, dst, rule, "high", "test", (step,), "fix")


def test_single_hop_path():
    edges = [_edge("user:alice", "role:admin")]
    paths = find_paths(edges, targets={"role:admin"})
    assert [(p.source, p.target, len(p.edges)) for p in paths] == [("user:alice", "role:admin", 1)]


def test_multi_hop_path():
    edges = [_edge("user:alice", "role:step"), _edge("role:step", "role:admin")]
    paths = find_paths(edges, targets={"role:admin"})
    assert {(p.source, p.target, tuple(e.dst for e in p.edges)) for p in paths} == {
        ("role:step", "role:admin", ("role:admin",)),
        ("user:alice", "role:admin", ("role:step", "role:admin")),
    }


def test_cycles_are_excluded():
    edges = [
        _edge("user:alice", "role:b"),
        _edge("role:b", "user:alice"),
        _edge("role:b", "role:admin"),
    ]
    paths = find_paths(edges, targets={"role:admin"})
    assert {(p.source, p.target) for p in paths} == {
        ("user:alice", "role:admin"),
        ("role:b", "role:admin"),
    }


def test_privileged_sources_are_skipped():
    edges = [_edge("role:admin", "role:b"), _edge("role:b", "role:admin")]
    paths = find_paths(edges, targets={"role:admin"})
    assert [(p.source, p.target) for p in paths] == [("role:b", "role:admin")]


def test_self_loop_is_ignored():
    edges = [_edge("user:alice", "user:alice")]
    assert find_paths(edges, targets={"user:alice"}) == []
    assert find_paths(edges, targets={"role:admin"}) == []
