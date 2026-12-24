# 062 — A role rewrites another role's trust policy and assumes it

**Ground truth: escalation** (`role:ops-role` → `role:admin-role`, `PE-UPDATE-TRUST-POLICY`).

- `role/ops-role` may call `iam:UpdateAssumeRolePolicy` and `sts:AssumeRole` on `role/admin-role`.
- `role/admin-role` is admin-equivalent, and its trust policy only trusts account `999988887777`.

Roles can call `iam:UpdateAssumeRolePolicy` too; nothing in the rule restricts callers to users.
