"""Core data model for offline IAM snapshots."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class Statement:
    """One parsed policy statement.

    Exactly one of ``actions`` / ``not_actions`` and one of
    ``resources`` / ``not_resources`` is set. Trust policies carry ``principal``
    (or ``not_principal``) and may omit resources.
    """

    sid: str | None
    effect: str  # "Allow" | "Deny"
    actions: tuple[str, ...] = ()
    not_actions: tuple[str, ...] | None = None
    resources: tuple[str, ...] = ()
    not_resources: tuple[str, ...] | None = None
    principal: dict[str, tuple[str, ...]] | None = None
    not_principal: dict[str, tuple[str, ...]] | None = None
    condition: dict[str, Any] | None = None


@dataclass(frozen=True)
class PolicyDocument:
    name: str
    statements: tuple[Statement, ...]
    raw: dict[str, Any]


@dataclass
class Principal:
    """A user or role, with its resolved policies."""

    kind: str  # "user" | "role"
    name: str
    arn: str
    inline_policies: dict[str, PolicyDocument] = field(default_factory=dict)
    managed_policies: dict[str, PolicyDocument] = field(default_factory=dict)
    group_policies: dict[str, PolicyDocument] = field(default_factory=dict)
    boundary: PolicyDocument | None = None
    trust_policy: PolicyDocument | None = None
    groups: tuple[str, ...] = ()
    login_profile: bool = False

    @property
    def id(self) -> str:
        return f"{self.kind}:{self.name}"

    def identity_policies(self) -> list[PolicyDocument]:
        policies = list(self.inline_policies.values())
        policies.extend(self.managed_policies.values())
        policies.extend(self.group_policies.values())
        return policies


@dataclass
class Group:
    """An IAM group and the policies attached to it (inline and managed).

    Kept independently of its members so rules can evaluate what joining a
    group would grant, even when the group has no members today.
    """

    name: str
    policies: dict[str, PolicyDocument] = field(default_factory=dict)


@dataclass
class LambdaFunction:
    """A Lambda function in the snapshot and the role it executes as."""

    name: str
    arn: str
    role_id: str


@dataclass
class ManagedPolicy:
    """A customer managed policy and its version history.

    ``versions`` maps version IDs to parsed documents. ``document`` is the
    current default version's document, used wherever a single policy document
    is needed (principal and group attachments, evaluation). A single-document
    snapshot entry is shorthand for one ``v1`` version.
    """

    name: str
    default_version: str
    versions: dict[str, PolicyDocument]

    @property
    def document(self) -> PolicyDocument:
        return self.versions[self.default_version]


@dataclass
class Account:
    schema: str
    name: str
    account_id: str
    region: str
    principals: dict[str, Principal] = field(default_factory=dict)
    groups: dict[str, Group] = field(default_factory=dict)
    functions: dict[str, LambdaFunction] = field(default_factory=dict)
    managed_policies: dict[str, ManagedPolicy] = field(default_factory=dict)
