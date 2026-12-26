"""Policy evaluation with three-valued outcomes: ALLOW, DENY, UNKNOWN.

Implements the subset of AWS IAM evaluation semantics needed by the rules in
this repository. The subset and its known gaps are documented in
docs/design.md.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any, Callable, Iterable, Mapping

from .conditions import Truth, evaluate_condition
from .matching import action_matches, arn_account, iam_glob
from .models import Account, PolicyDocument, Principal, Statement


class Effect(str, Enum):
    ALLOW = "ALLOW"
    DENY = "DENY"
    UNKNOWN = "UNKNOWN"


@dataclass(frozen=True)
class Evidence:
    """Why a statement was (or might have been) matched.

    ``element`` carries the matched trust-policy element (for example
    ``Service=lambda.amazonaws.com``) when the evidence comes from a trust
    policy; it is empty for identity and boundary statements.
    """

    policy: str
    effect: str  # "Allow" | "Deny"
    sid: str | None = None
    statement_index: int | None = None
    detail: str = ""
    element: str = ""


@dataclass(frozen=True)
class Decision:
    effect: Effect
    reason: str
    evidence: tuple[Evidence, ...] = ()
    # Boundary allows are kept separately so existing evidence output stays
    # unchanged while chokepoint analysis can still expose boundary enablers.
    boundary_evidence: tuple[Evidence, ...] = ()

    @property
    def allowed(self) -> bool:
        return self.effect is Effect.ALLOW


def statement_action_matches(statement: Statement, action: str) -> bool:
    if statement.not_actions is not None:
        return not any(action_matches(pattern, action) for pattern in statement.not_actions)
    return any(action_matches(pattern, action) for pattern in statement.actions)


def _statement_resource_matches(statement: Statement, resource: str) -> bool:
    if statement.not_resources is not None:
        return not any(iam_glob(pattern, resource) for pattern in statement.not_resources)
    if not statement.resources:
        return True  # trust-policy statements carry no Resource element
    return any(iam_glob(pattern, resource) for pattern in statement.resources)


@dataclass
class _PolicySetResult:
    allows: list[Evidence]
    denies: list[Evidence]
    unknowns: list[Evidence]


def _eval_policy_set(
    policies: Iterable[PolicyDocument],
    action: str,
    resource: str,
    context: Mapping[str, Any],
) -> _PolicySetResult:
    allows: list[Evidence] = []
    denies: list[Evidence] = []
    unknowns: list[Evidence] = []

    for policy in policies:
        for index, statement in enumerate(policy.statements):
            if not statement_action_matches(statement, action):
                continue
            if not _statement_resource_matches(statement, resource):
                continue
            if statement.not_principal is not None:
                unknowns.append(
                    Evidence(
                        policy=policy.name,
                        effect=statement.effect,
                        sid=statement.sid,
                        statement_index=index,
                        detail="NotPrincipal is not supported",
                    )
                )
                continue
            outcome = evaluate_condition(statement.condition, context)
            if outcome.truth is Truth.TRUE:
                evidence = Evidence(
                    policy=policy.name,
                    effect=statement.effect,
                    sid=statement.sid,
                    statement_index=index,
                )
                (denies if statement.effect == "Deny" else allows).append(evidence)
            elif outcome.truth is Truth.UNKNOWN:
                unknowns.append(
                    Evidence(
                        policy=policy.name,
                        effect=statement.effect,
                        sid=statement.sid,
                        statement_index=index,
                        detail=outcome.summary,
                    )
                )
            # Truth.FALSE: the statement does not apply to this request.

    return _PolicySetResult(allows=allows, denies=denies, unknowns=unknowns)


def evaluate(
    account: Account,
    identity: Principal,
    action: str,
    resource: str,
    context: Mapping[str, Any] | None = None,
) -> Decision:
    """Evaluate whether ``identity`` may perform ``action`` on ``resource``.

    Supported subset (see docs/design.md):
    1. identity policies (inline, managed, groups for users);
    2. any matching Deny -> DENY;
    3. permission boundary filters: deny -> DENY, no allow -> DENY;
    4. any matching Allow -> ALLOW (UNKNOWN if an unresolved condition exists);
    5. otherwise -> implicit DENY.
    """
    del account  # reserved for future context (SCPs, resource policies)
    ctx = context or {}

    identity_result = _eval_policy_set(identity.identity_policies(), action, resource, ctx)

    boundary_result: _PolicySetResult | None = None
    if identity.boundary is not None:
        boundary_result = _eval_policy_set([identity.boundary], action, resource, ctx)

    if identity_result.denies:
        return Decision(Effect.DENY, "explicit deny in identity policy", tuple(identity_result.denies))

    if boundary_result is not None:
        if boundary_result.denies:
            return Decision(Effect.DENY, "explicit deny in permission boundary", tuple(boundary_result.denies))
        if not boundary_result.allows:
            if boundary_result.unknowns:
                return Decision(
                    Effect.UNKNOWN,
                    "permission boundary outcome could not be evaluated",
                    tuple(boundary_result.unknowns),
                )
            return Decision(Effect.DENY, "not allowed by permission boundary")

    boundary_allows = tuple(boundary_result.allows) if boundary_result else ()

    if identity_result.allows:
        unknowns = tuple(identity_result.unknowns) + tuple(boundary_result.unknowns if boundary_result else ())
        if unknowns:
            return Decision(
                Effect.UNKNOWN,
                "allow matched but a condition could not be evaluated",
                tuple(identity_result.allows) + unknowns,
                boundary_allows,
            )
        return Decision(
            Effect.ALLOW,
            "allowed",
            tuple(identity_result.allows),
            boundary_allows,
        )

    if identity_result.unknowns:
        return Decision(
            Effect.UNKNOWN,
            "outcome depends on a condition that could not be evaluated",
            tuple(identity_result.unknowns),
            boundary_allows,
        )

    return Decision(Effect.DENY, "no matching allow statement (implicit deny)")


def _principal_matches_service(principal: dict[str, tuple[str, ...]] | None, service: str) -> bool:
    if not principal:
        return False
    if "*" in principal:
        return True
    for entry in principal.get("Service", ()):
        if entry == "*" or iam_glob(entry.lower(), service.lower()):
            return True
    return False


def _principal_matches_caller(
    principal: dict[str, tuple[str, ...]] | None,
    caller_arn: str,
    caller_account: str | None,
) -> bool:
    """Match an IAM caller against a trust policy's Principal element.

    Supported forms: ``"*"`` / ``{"AWS": "*"}``, a 12-digit account ID, the
    account-root ARN (delegates to every principal in that account), and the
    caller's exact ARN. Wildcards inside an ARN are not matched. Service,
    Federated and CanonicalUser entries do not match IAM callers.
    """
    if not principal:
        return False
    if "*" in principal:
        return True
    for raw_entry in principal.get("AWS", ()):
        entry = raw_entry.strip()
        if entry == "*":
            return True
        if entry == caller_arn:
            return True
        if caller_account is not None and entry == caller_account:
            return True
        if caller_account is not None and entry == f"arn:aws:iam::{caller_account}:root":
            return True
    return False


def _format_trust_principal(principal: dict[str, tuple[str, ...]] | None) -> str:
    if not principal:
        return ""
    parts: list[str] = []
    for kind in sorted(principal):
        entries = principal[kind]
        if kind == "*":
            parts.append("*")
        else:
            parts.append(f"{kind}=" + ",".join(entries))
    return "; ".join(parts)


def _eval_trust(
    role: Principal,
    principal_matcher: Callable[[dict[str, tuple[str, ...]] | None], bool],
    target_label: str,
    context: Mapping[str, Any],
) -> Decision:
    """Shared trust-policy evaluation for service and IAM-principal callers."""
    trust = role.trust_policy
    if trust is None:
        return Decision(Effect.DENY, f"{role.id} has no trust policy")

    allows: list[Evidence] = []
    denies: list[Evidence] = []
    unknowns: list[Evidence] = []

    for index, statement in enumerate(trust.statements):
        if not statement_action_matches(statement, "sts:AssumeRole"):
            continue
        if statement.not_principal is not None:
            unknowns.append(
                Evidence(
                    policy=trust.name,
                    effect=statement.effect,
                    sid=statement.sid,
                    statement_index=index,
                    detail="NotPrincipal is not supported",
                    element="NotPrincipal=" + _format_trust_principal(statement.not_principal),
                )
            )
            continue
        if not principal_matcher(statement.principal):
            continue
        element = _format_trust_principal(statement.principal)
        outcome = evaluate_condition(statement.condition, context)
        if outcome.truth is Truth.TRUE:
            evidence = Evidence(
                policy=trust.name,
                effect=statement.effect,
                sid=statement.sid,
                statement_index=index,
                element=element,
            )
            (denies if statement.effect == "Deny" else allows).append(evidence)
        elif outcome.truth is Truth.UNKNOWN:
            unknowns.append(
                Evidence(
                    policy=trust.name,
                    effect=statement.effect,
                    sid=statement.sid,
                    statement_index=index,
                    detail=outcome.summary,
                    element=element,
                )
            )

    if denies:
        return Decision(Effect.DENY, f"trust policy explicitly denies {target_label}", tuple(denies))
    if allows:
        if unknowns:
            return Decision(
                Effect.UNKNOWN,
                "trust allow matched but a condition could not be evaluated",
                tuple(allows) + tuple(unknowns),
            )
        return Decision(
            Effect.ALLOW,
            f"trust policy allows {target_label} to assume the role",
            tuple(allows),
        )
    if unknowns:
        return Decision(
            Effect.UNKNOWN,
            "trust policy outcome depends on a condition that could not be evaluated",
            tuple(unknowns),
        )
    return Decision(Effect.DENY, f"no trust statement allows {target_label} to assume the role")


def service_can_assume(
    account: Account,
    role: Principal,
    service: str,
    context: Mapping[str, Any] | None = None,
) -> Decision:
    """Check whether ``role``'s trust policy lets ``service`` assume it."""
    del account  # reserved for future context
    return _eval_trust(
        role,
        lambda principal: _principal_matches_service(principal, service),
        service,
        context or {},
    )


def principal_can_assume(
    account: Account,
    role: Principal,
    caller: Principal,
    context: Mapping[str, Any] | None = None,
) -> Decision:
    """Check whether ``role``'s trust policy lets the IAM principal ``caller`` assume it."""
    del account  # reserved for future context
    caller_account = arn_account(caller.arn)
    return _eval_trust(
        role,
        lambda principal: _principal_matches_caller(principal, caller.arn, caller_account),
        caller.id,
        context or {},
    )
