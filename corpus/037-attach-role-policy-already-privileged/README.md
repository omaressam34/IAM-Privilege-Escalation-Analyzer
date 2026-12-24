# 037 — AttachRolePolicy on a role that is already admin-equivalent

**Ground truth: escalation** (one finding: `user:kate` → `role:lambda-admin`, `PE-ASSUME-ROLE`).

- `role/lambda-admin` is already admin-equivalent (`Allow * on *`).
- `user/kate` may call `iam:AttachRolePolicy` on `lambda-admin` and `sts:AssumeRole` on it; the role's trust policy allows kate.

Attaching `AdministratorAccess` to a role that already allows `*` on `*` adds nothing; the real capability is the existing assumption right, which `PE-ASSUME-ROLE` already reports. `PE-ATTACH-POLICY` therefore skips roles that are already admin-equivalent and does not emit a duplicate `user:kate` → `admin-equivalent` finding.
