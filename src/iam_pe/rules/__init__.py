"""Implemented escalation rules and the rule runner."""

from __future__ import annotations

from ..graph import RuleResult
from ..models import Account
from .add_user_to_group import AddUserToGroupRule
from .assume_role import AssumeRoleRule
from .attach_policy import AttachPolicyRule
from .passrole_ec2 import PassRoleEc2Rule
from .base import Rule
from .create_access_key import CreateAccessKeyRule
from .create_policy_version import CreatePolicyVersionRule
from .login_profile import CreateLoginProfileRule, UpdateLoginProfileRule
from .passrole_lambda import PassRoleLambdaRule
from .put_policy import PutPolicyRule
from .set_default_policy_version import SetDefaultPolicyVersionRule
from .update_function_code import UpdateFunctionCodeRule
from .update_trust_policy import UpdateTrustPolicyRule

RULES: tuple[Rule, ...] = (
    PassRoleLambdaRule(),
    AssumeRoleRule(),
    CreatePolicyVersionRule(),
    SetDefaultPolicyVersionRule(),
    AttachPolicyRule(),
    PutPolicyRule(),
    AddUserToGroupRule(),
    UpdateTrustPolicyRule(),
    PassRoleEc2Rule(),
    UpdateFunctionCodeRule(),
    CreateAccessKeyRule(),
    CreateLoginProfileRule(),
    UpdateLoginProfileRule(),
)


def run_rules(account: Account) -> RuleResult:
    combined = RuleResult()
    for rule in RULES:
        result = rule.evaluate(account)
        combined.edges.extend(result.edges)
        combined.unconfirmed.extend(result.unconfirmed)
    return combined
