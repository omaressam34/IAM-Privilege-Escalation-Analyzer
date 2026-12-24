# 041 — PutRolePolicy on the role's own ARN

**Ground truth: escalation** (`role:ops-role` → `admin-equivalent`, `PE-PUT-POLICY`).

- `role/ops-role` has read-only S3 access and is not admin-equivalent today.
- Its inline policy allows `iam:PutRolePolicy` on its own role ARN.

The role can write an inline `Allow * on *` policy on itself and becomes admin-equivalent.
