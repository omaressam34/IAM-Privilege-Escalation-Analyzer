# 134 — PassRole to an admin role without cloudformation:CreateStack

**Ground truth: no escalation.**

- `user/alice` may call `iam:PassRole` on `role/cloudformation-admin`, which trusts `cloudformation.amazonaws.com` and is admin-equivalent.
- Alice has no permission to create (or otherwise execute) a CloudFormation stack.

Without `cloudformation:CreateStack`, the service-specific step is implicitly denied and the chain is disqualified; silently passing a role does nothing on its own.
