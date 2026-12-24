"""Escalation graph primitives and breadth-first path search."""

from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass, field

from .evaluator import Decision


@dataclass(frozen=True)
class Step:
    action: str
    resource: str
    decision: Decision
    description: str = ""


@dataclass(frozen=True)
class Edge:
    """A confirmed escalation step from one principal to another."""

    src: str
    dst: str
    rule_id: str
    severity: str
    title: str
    steps: tuple[Step, ...]
    remediation: str


@dataclass(frozen=True)
class UnconfirmedEdge:
    """A chain where nothing is denied but at least one step is UNKNOWN."""

    src: str
    dst: str
    rule_id: str
    steps: tuple[Step, ...]


@dataclass(frozen=True)
class Path:
    source: str
    target: str
    edges: tuple[Edge, ...]


@dataclass
class RuleResult:
    edges: list[Edge] = field(default_factory=list)
    unconfirmed: list[UnconfirmedEdge] = field(default_factory=list)


def find_paths(
    edges: list[Edge],
    targets: set[str],
    *,
    max_paths: int = 50,
    max_depth: int = 8,
) -> list[Path]:
    """Find simple paths from non-privileged nodes to privileged targets.

    Breadth-first search per source, so shorter paths are reported first.
    Cycles (e.g. a role that can assume itself) are excluded, and a path stops
    as soon as it reaches a privileged target.
    """
    adjacency: dict[str, list[Edge]] = defaultdict(list)
    for edge in edges:
        adjacency[edge.src].append(edge)

    paths: list[Path] = []
    for source in sorted(adjacency):
        if source in targets:
            continue  # already privileged: not an escalation
        seen_first: set[str] = {source}
        queue: deque[tuple[Edge, ...]] = deque()
        for edge in adjacency[source]:
            if edge.dst not in seen_first:
                seen_first.add(edge.dst)
                queue.append((edge,))
        while queue and len(paths) < max_paths:
            path = queue.popleft()
            last = path[-1]
            if last.dst in targets:
                paths.append(Path(source=source, target=last.dst, edges=path))
                continue
            if len(path) >= max_depth:
                continue
            used = {source} | {step_edge.dst for step_edge in path}
            for nxt in adjacency.get(last.dst, ()):
                if nxt.dst in used:
                    continue
                queue.append(path + (nxt,))
    return paths
