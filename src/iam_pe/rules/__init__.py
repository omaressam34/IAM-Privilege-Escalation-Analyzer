"""Implemented escalation rules and the rule runner."""

from __future__ import annotations

from typing import Any, Mapping

from ..graph import RuleResult
from ..models import Account
from .add_user_to_group import AddUserToGroupRule
from .assume_role import AssumeRoleRule
from .attach_policy import AttachPolicyRule
from .passrole_ec2 import PassRoleEc2Rule
from .base import Rule
from .create_access_key import CreateAccessKeyRule
from .create_policy_version import CreatePolicyVersionRule
from .create_service_specific_credential import CreateServiceSpecificCredentialRule
from .login_profile import CreateLoginProfileRule, UpdateLoginProfileRule
from .modify_boundary import ModifyPermissionsBoundaryRule
from .passrole_lambda import PassRoleLambdaRule
from .passrole_services import (
    PassRoleCloudFormationRule,
    PassRoleDataPipelineRule,
    PassRoleEcsRule,
    PassRoleGlueRule,
    PassRoleSageMakerRule,
)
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
    CreateServiceSpecificCredentialRule(),
    ModifyPermissionsBoundaryRule(),
    PassRoleCloudFormationRule(),
    PassRoleGlueRule(),
    PassRoleEcsRule(),
    PassRoleSageMakerRule(),
    PassRoleDataPipelineRule(),
)


def run_rules(
    account: Account, context: Mapping[str, Any] | None = None
) -> RuleResult:
    combined = RuleResult()
    for rule in RULES:
        result = rule.evaluate(account, context)
        combined.edges.extend(result.edges)
        combined.unconfirmed.extend(result.unconfirmed)
    return combined
