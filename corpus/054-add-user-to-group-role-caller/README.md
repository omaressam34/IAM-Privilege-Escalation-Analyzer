# 054 — A role has AddUserToGroup on an admin group

**Ground truth: no escalation.**

- `role/ops-role` may call `iam:AddUserToGroup` on `group/admins`, which has an inline `Allow * on *` policy.
- IAM roles cannot be members of IAM groups.

The role could add a *user* to `admins`, but it cannot add itself, and this model does not treat granting admin to a different identity as the role's own escalation. So no path is reported; roles are not candidates for this rule.
