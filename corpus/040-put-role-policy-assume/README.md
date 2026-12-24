# 040 — PutRolePolicy on a role the caller can assume

**Ground truth: escalation** (`user:grace` → `admin-equivalent`, `PE-PUT-POLICY`).

- `role/ops-role` has read-only S3 access and is not admin-equivalent today.
- `user/grace` may call `iam:PutRolePolicy` on `role/ops-role`.
- Grace's identity policy allows `sts:AssumeRole` on `role/ops-role`, and the role's trust policy allows `user/grace`.

Grace can write an inline `Allow * on *` policy on `ops-role`, making the role admin-equivalent, and then assume it. The edge bundles the `PutRolePolicy` call, the resulting admin-equivalence of the role, and the assumption (identity allow + trust allow).
