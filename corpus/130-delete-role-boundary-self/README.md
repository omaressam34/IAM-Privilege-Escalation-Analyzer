# 130 — DeleteRolePermissionsBoundary removes the role's restrictive boundary

**Ground truth: escalation** (`role:ops-role` → `admin-equivalent`, `PE-MODIFY-PERMISSIONS-BOUNDARY`).

- `role/ops-role` has an inline policy allowing `*` on `*`, but its permission boundary only allows `s3:GetObject` and `iam:DeleteRolePermissionsBoundary` on the role's own ARN.
- The role may call `iam:DeleteRolePermissionsBoundary` on `arn:aws:iam::111122223333:role/ops-role`.

Deleting the boundary leaves the role's inline admin policy uncapped, making the role admin-equivalent. The rule probes the post-deletion role with the evaluator, which returns `ALLOW` for `*` on `*`.
