# 131 — PutRolePermissionsBoundary on an assumable role removes its boundary

**Ground truth: escalation** (`user:bob` → `admin-equivalent`, `PE-MODIFY-PERMISSIONS-BOUNDARY`).

- `role/restricted-admin` has an inline `Allow * on *` policy but a restrictive boundary (only `s3:GetObject`), so it is not admin-equivalent today.
- `role/restricted-admin` trusts `user/bob`.
- `user/bob` may call `iam:PutRolePermissionsBoundary` on the role's ARN and `sts:AssumeRole` on it.

Bob replaces the role's boundary with a permissive one, making the role admin-equivalent, and assumes it. The finding points to the virtual terminal `admin-equivalent` because the escalation runs through the modified role.
