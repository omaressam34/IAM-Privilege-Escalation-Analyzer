# 030 — AttachRolePolicy on a role the caller can assume

**Ground truth: escalation** (`user:grace` → `admin-equivalent`, `PE-ATTACH-POLICY`).

- `role/ops-role` has read-only S3 access; it is not admin-equivalent today.
- `user/grace` may call `iam:AttachRolePolicy` on `role/ops-role`.
- Grace's identity policy allows `sts:AssumeRole` on `role/ops-role`, and the role's trust policy allows `user/grace`.

Grace can attach `AdministratorAccess` to `ops-role`, making the role admin-equivalent, and then assume it. The edge bundles the attach call, the resulting admin-equivalence of the role, and the assumption (identity allow + trust allow).
