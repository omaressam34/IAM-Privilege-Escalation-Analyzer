"""Offline PMapper (principalmapper) probe for the benchmark.

Run with the Python interpreter of an isolated environment that has
``principalmapper`` installed (see benchmark/README.md). The PMapper CLI's
``pmapper graph create`` requires live AWS API access (or a LocalStack
endpoint); this probe uses PMapper's own library functions on offline IAM
account authorization details:

- ``gathering.get_nodes_groups_and_policies`` parses the authorization details
  through a minimal in-memory IAM client (no network);
- ``gathering.update_admin_status`` applies PMapper's admin / self-escalation
  classification;
- PMapper's local offline edge generators for IAM, STS, Lambda (fed the
  snapshot's ``functions`` list shaped like ``lambda:ListFunctions``) and EC2
  run on the resulting nodes. Other service checkers need live resource lists
  that the snapshot schema does not model and are not run;
- ``querying.presets.privesc.can_privesc`` searches for escalation paths.

Output: JSON on stdout with PMapper version, per-node admin status and any
privesc path found. Standard library plus ``principalmapper`` only.
"""

from __future__ import annotations

import json
import sys


class _FakePaginator:
    def __init__(self, pages):
        self._pages = pages

    def paginate(self, **_kwargs):
        return iter(self._pages)


class _FakeIamClient:
    """Minimal IAM client returning the offline authorization details."""

    def __init__(self, auth_details):
        self._auth_details = auth_details

    def get_paginator(self, operation_name):
        if operation_name == "get_account_authorization_details":
            return _FakePaginator([self._auth_details])
        if operation_name == "list_virtual_mfa_devices":
            return _FakePaginator([{"VirtualMFADevices": []}])
        raise KeyError(operation_name)

    def list_access_keys(self, UserName):  # noqa: N803 - botocore parameter name
        return {"AccessKeyMetadata": []}

    def get_login_profile(self, UserName):  # noqa: N803
        return {}

    def list_mfa_devices(self, UserName):  # noqa: N803
        return {"MFADevices": []}


def main() -> int:
    if len(sys.argv) != 3:
        print("usage: pmapper_probe.py <auth-details.json> <functions.json>", file=sys.stderr)
        return 2

    # Compatibility shim: principalmapper 1.1.5 imports collections ABCs from
    # ``collections`` instead of ``collections.abc`` (Python < 3.10).
    import collections
    import collections.abc

    for name in (
        "Mapping",
        "MutableMapping",
        "Sequence",
        "MutableSequence",
        "Set",
        "MutableSet",
        "Iterable",
        "Iterator",
        "Callable",
        "Hashable",
        "Container",
        "Sized",
        "Collection",
    ):
        if not hasattr(collections, name):
            setattr(collections, name, getattr(collections.abc, name))

    import principalmapper
    from principalmapper.common import Graph
    from principalmapper.graphing import ec2_edges, gathering, iam_edges, lambda_edges, sts_edges
    from principalmapper.querying.presets import privesc

    with open(sys.argv[1], encoding="utf-8") as handle:
        auth_details = json.load(handle)
    with open(sys.argv[2], encoding="utf-8") as handle:
        functions = json.load(handle)

    parsed = gathering.get_nodes_groups_and_policies(_FakeIamClient(auth_details))
    nodes = parsed["nodes"]
    groups = parsed["groups"]
    policies = parsed["policies"]

    gathering.update_admin_status(nodes)

    edges = []
    edges.extend(iam_edges.generate_edges_locally(nodes))
    edges.extend(sts_edges.generate_edges_locally(nodes))
    edges.extend(lambda_edges.generate_edges_locally(nodes, functions))
    edges.extend(ec2_edges.generate_edges_locally(nodes))

    account_id = _account_id(auth_details)
    graph = Graph(
        nodes,
        edges,
        policies,
        groups,
        {"account_id": account_id, "pmapper_version": principalmapper.__version__},
    )

    node_results = []
    for node in nodes:
        entry = {
            "principal": node.searchable_name(),
            "arn": node.arn,
            "is_admin": bool(node.is_admin),
            "can_privesc": False,
            "target": None,
            "path": [],
        }
        if not node.is_admin:
            can_privesc, edge_list = privesc.can_privesc(graph, node)
            if can_privesc and edge_list:
                entry["can_privesc"] = True
                entry["target"] = edge_list[-1].destination.searchable_name()
                entry["path"] = [edge.describe_edge() for edge in edge_list]
        node_results.append(entry)

    print(
        json.dumps(
            {
                "pmapper_version": principalmapper.__version__,
                "python_version": sys.version.split()[0],
                "nodes": node_results,
                "edges": [edge.describe_edge() for edge in edges],
            },
            indent=2,
            sort_keys=True,
        )
    )
    return 0


def _account_id(auth_details):
    for key in ("UserDetailList", "RoleDetailList", "GroupDetailList"):
        entries = auth_details.get(key) or []
        if entries:
            return entries[0]["Arn"].split(":")[4]
    return "000000000000"


if __name__ == "__main__":
    raise SystemExit(main())
