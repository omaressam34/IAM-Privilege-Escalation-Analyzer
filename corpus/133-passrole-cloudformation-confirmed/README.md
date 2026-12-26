# 133 — PassRole to an admin role via CloudFormation CreateStack

**Ground truth: escalation** (`user:alice` → `role:cloudformation-admin`, `PE-PASSROLE-CLOUDFORMATION`).

- `role/cloudformation-admin` is admin-equivalent and trusts `cloudformation.amazonaws.com`.
- `user/alice` may call `iam:PassRole` on the role's ARN and `cloudformation:CreateStack` on `*`.

Alice creates a stack that runs with the passed service role and performs stack operations with its admin permissions. The rule checks PassRole, `cloudformation:CreateStack` on the account/region stack wildcard, and the CloudFormation trust relation.
