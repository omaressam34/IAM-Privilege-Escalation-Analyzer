# 135 — CloudFormation CreateStack with a role that does not trust CloudFormation

**Ground truth: no escalation.**

- `user/alice` may call `iam:PassRole` on `role/cloudformation-admin` and `cloudformation:CreateStack` on `*`.
- The role is admin-equivalent but its trust policy only allows `lambda.amazonaws.com`, not `cloudformation.amazonaws.com`.

CloudFormation cannot assume the passed role, so the trust step is denied and the chain is disqualified.
