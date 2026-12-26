"""Chokepoint analysis: choose enablers that hit every reported path.

This is a deterministic hitting-set (set-cover) reduction over the enablers
already exposed on report steps. Candidate counts of 20 or fewer are solved
exactly; larger candidate sets use a deterministic greedy approximation.
"""

from __future__ import annotations

from typing import Any, Mapping, Sequence

from .rules import RULES

EXACT_CANDIDATE_LIMIT = 20

CHOKEPOINT_CAVEAT = (
    "These entries are candidates to review, not automatic removal recommendations: "
    "removing or restricting an enabler may break legitimate use or other workloads."
)

_RULE_REMEDIATIONS: dict[str, str] = {rule.id: rule.remediation for rule in RULES}


def _alternative_mitigation(rule_ids: Sequence[str]) -> str | None:
    remediations: list[str] = []
    for rule_id in sorted(set(rule_ids)):
        remediation = _RULE_REMEDIATIONS.get(rule_id)
        if remediation and remediation not in remediations:
            remediations.append(remediation)
    return " ".join(remediations) if remediations else None


def _path_items(
    report: Mapping[str, Any], *, include_unconfirmed: bool
) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    seen: set[str] = set()
    groups: list[tuple[str, str]] = [("confirmed", "findings")]
    if include_unconfirmed:
        groups.append(("unconfirmed", "unconfirmed"))
    for status, key in groups:
        for raw in report.get(key, ()) or ():
            path_id = str(raw.get("stable_id") or raw.get("id") or "")
            if not path_id or path_id in seen:
                continue
            seen.add(path_id)
            steps = list(raw.get("steps", ()) or ())
            enablers = _actionable_enablers(steps)
            items.append(
                {
                    "path_id": path_id,
                    "report_id": str(raw.get("id", "")),
                    "status": status,
                    "rule": str(raw.get("rule", "")),
                    "steps": steps,
                    "enablers": enablers,
                    "remediation": raw.get("remediation"),
                }
            )
    items.sort(key=lambda item: (item["path_id"], item["report_id"]))
    return items


def _actionable_enablers(steps: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    all_enablers: list[dict[str, Any]] = []
    for step in steps:
        for enabler in step.get("enablers", ()) or ():
            if isinstance(enabler, Mapping) and enabler.get("id"):
                all_enablers.append(dict(enabler))
    actionable = [
        enabler
        for enabler in all_enablers
        if not enabler.get("synthetic", False)
        and str(enabler.get("effect", "Allow")).lower() == "allow"
    ]
    if not actionable:
        actionable = [
            enabler for enabler in all_enablers if not enabler.get("synthetic", False)
        ]
    if not actionable:
        actionable = all_enablers
    return actionable


def _merge_candidate(
    candidate: dict[str, Any], enabler: Mapping[str, Any]
) -> None:
    if enabler.get("action"):
        candidate["actions"].add(str(enabler["action"]))
    if enabler.get("resource"):
        candidate["resources"].add(str(enabler["resource"]))
    if enabler.get("trust_element"):
        candidate["trust_elements"].add(str(enabler["trust_element"]))
    if not candidate["detail"] and enabler.get("detail"):
        candidate["detail"] = str(enabler["detail"])


def _new_candidate(enabler: Mapping[str, Any]) -> dict[str, Any]:
    candidate: dict[str, Any] = {
        "id": str(enabler["id"]),
        "type": str(enabler.get("type", "policy_statement")),
        "policy": str(enabler.get("policy", "")),
        "sid": enabler.get("sid"),
        "statement_index": enabler.get("statement_index"),
        "effect": str(enabler.get("effect", "Allow")),
        "detail": str(enabler.get("detail", "")),
        "synthetic": bool(enabler.get("synthetic", False)),
        "actions": set(),
        "resources": set(),
        "trust_elements": set(),
    }
    _merge_candidate(candidate, enabler)
    return candidate


def _enabler_descriptor(candidate: Mapping[str, Any]) -> dict[str, Any]:
    actions = sorted(candidate["actions"])
    resources = sorted(candidate["resources"])
    trust_elements = sorted(candidate["trust_elements"])
    descriptor: dict[str, Any] = {
        "id": candidate["id"],
        "type": candidate["type"],
        "policy": candidate["policy"],
        "sid": candidate["sid"],
        "statement_index": candidate["statement_index"],
        "action": actions[0] if actions else None,
        "resource": resources[0] if resources else None,
        "effect": candidate["effect"],
        "detail": candidate["detail"],
        "synthetic": candidate["synthetic"],
    }
    if actions:
        descriptor["actions"] = actions
    if resources:
        descriptor["resources"] = resources
    if trust_elements:
        descriptor["trust_element"] = trust_elements[0]
        descriptor["trust_elements"] = trust_elements
    return descriptor


def _greedy_hitting_set(
    path_ids: Sequence[str],
    path_candidates: Mapping[str, Sequence[str]],
    coverage: Mapping[str, set[str]],
) -> list[str]:
    del path_candidates
    uncovered = set(path_ids)
    selected: list[str] = []
    candidates = sorted(coverage)
    while uncovered:
        best_id: str | None = None
        best_count = 0
        # Iterating sorted candidate IDs and only replacing on a strictly
        # larger score makes ties deterministic (lexicographically first ID).
        for candidate_id in candidates:
            new_count = len(coverage[candidate_id] & uncovered)
            if new_count > best_count:
                best_id = candidate_id
                best_count = new_count
        if best_id is None or best_count == 0:
            break
        selected.append(best_id)
        uncovered -= coverage[best_id]
    return selected


def _exact_hitting_set(
    path_ids: Sequence[str],
    path_candidates: Mapping[str, Sequence[str]],
    coverage: Mapping[str, set[str]],
) -> list[str]:
    all_paths = set(path_ids)
    best: tuple[str, ...] | None = None

    def search(selected: set[str], covered: set[str]) -> None:
        nonlocal best
        if best is not None and len(selected) >= len(best):
            # A complete solution at the same size was already considered; any
            # extension would be larger.
            if covered == all_paths:
                candidate = tuple(sorted(selected))
                if (len(candidate), candidate) < (len(best), best):
                    best = candidate
            return
        uncovered = [path_id for path_id in sorted(all_paths) if path_id not in covered]
        if not uncovered:
            candidate = tuple(sorted(selected))
            if best is None or (len(candidate), candidate) < (len(best), best):
                best = candidate
            return

        # Branch on the uncovered path with the fewest candidate enablers;
        # path ID breaks ties deterministically.
        chosen_path = min(
            uncovered, key=lambda path_id: (len(path_candidates[path_id]), path_id)
        )
        for candidate_id in path_candidates[chosen_path]:
            if candidate_id in selected:
                continue
            search(
                selected | {candidate_id},
                covered | coverage[candidate_id],
            )

    search(set(), set())
    return list(best) if best is not None else []


def build_chokepoints(
    report: Mapping[str, Any], *, include_unconfirmed: bool = False
) -> dict[str, Any]:
    """Return ``{"chokepoints": [...], "summary": {...}}`` for a report."""

    paths = _path_items(report, include_unconfirmed=include_unconfirmed)
    total_paths = len(paths)
    path_candidates: dict[str, list[str]] = {}
    candidates: dict[str, dict[str, Any]] = {}
    coverage: dict[str, set[str]] = {}
    path_rules: dict[str, str] = {}
    path_report_ids: dict[str, str] = {}

    for path in paths:
        path_id = path["path_id"]
        path_report_ids[path_id] = path["report_id"]
        path_rules[path_id] = path["rule"]
        enabler_ids = sorted({str(enabler["id"]) for enabler in path["enablers"]})
        path_candidates[path_id] = enabler_ids
        for enabler in path["enablers"]:
            enabler_id = str(enabler["id"])
            if enabler_id not in candidates:
                candidates[enabler_id] = _new_candidate(enabler)
            else:
                _merge_candidate(candidates[enabler_id], enabler)
            coverage.setdefault(enabler_id, set()).add(path_id)

    candidate_count = len(candidates)
    method = "exact" if candidate_count <= EXACT_CANDIDATE_LIMIT else "greedy"
    if method == "exact":
        selected_ids = _exact_hitting_set(
            [path["path_id"] for path in paths], path_candidates, coverage
        )
    else:
        selected_ids = _greedy_hitting_set(
            [path["path_id"] for path in paths], path_candidates, coverage
        )

    # Rank selected enablers by the number of paths they close, then by ID.
    selected_ids = sorted(
        selected_ids, key=lambda candidate_id: (-len(coverage[candidate_id]), candidate_id)
    )

    entries: list[dict[str, Any]] = []
    covered_by_selected: set[str] = set()
    for rank, candidate_id in enumerate(selected_ids, start=1):
        candidate = candidates[candidate_id]
        descriptor = _enabler_descriptor(candidate)
        closed_paths = sorted(coverage[candidate_id])
        covered_by_selected.update(closed_paths)
        closes = len(closed_paths)
        entry: dict[str, Any] = {
            "rank": rank,
            "enabler_id": candidate_id,
            "enabler": descriptor,
            "type": descriptor["type"],
            "policy": descriptor["policy"],
            "sid": descriptor["sid"],
            "statement_index": descriptor["statement_index"],
            "action": descriptor["action"],
            "resource": descriptor["resource"],
            "trust_element": descriptor.get("trust_element"),
            "effect": descriptor["effect"],
            "detail": descriptor["detail"],
            "synthetic": descriptor["synthetic"],
            "actions": descriptor.get("actions", []),
            "resources": descriptor.get("resources", []),
            "closes": closes,
            "total_paths": total_paths,
            "closes_text": f"closes {closes} of {total_paths} paths",
            "path_ids": closed_paths,
            "finding_ids": [path_report_ids[path_id] for path_id in closed_paths],
            "alternative_mitigation": _alternative_mitigation(
                [path_rules[path_id] for path_id in closed_paths]
            ),
            "method": method,
            "caveat": CHOKEPOINT_CAVEAT,
        }
        if "trust_elements" in descriptor:
            entry["trust_elements"] = descriptor["trust_elements"]
        entries.append(entry)

    summary = {
        "method": method,
        "candidate_count": candidate_count,
        "total_paths": total_paths,
        "confirmed_paths": sum(1 for path in paths if path["status"] == "confirmed"),
        "unconfirmed_paths": sum(1 for path in paths if path["status"] == "unconfirmed"),
        "selected_count": len(entries),
        "covered_paths": len(covered_by_selected),
        "include_unconfirmed": include_unconfirmed,
        "caveat": CHOKEPOINT_CAVEAT,
    }
    return {"chokepoints": entries, "summary": summary}
