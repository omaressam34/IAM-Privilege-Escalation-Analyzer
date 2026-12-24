# 031 — AttachRolePolicy on the role's own ARN

**Ground truth: escalation** (`role:ops-role` → `admin-equivalent`, `PE-ATTACH-POLICY`).

- `role/ops-role` has read-only S3 access and is not admin-equivalent today.
- Its inline policy allows `iam:AttachRolePolicy` on its own role ARN.

The role can attach `AdministratorAccess` to itself and becomes admin-equivalent. No other principal needs to be involved.
