# 036 — AttachRolePolicy on a role the caller may not assume

**Ground truth: no escalation.**

- `user/heidi` may call `iam:AttachRolePolicy` on `role/ops-role` and her identity policy allows `sts:AssumeRole` on it.
- `ops-role`'s trust policy allows only `user/other`, not heidi.

Heidi could attach `AdministratorAccess` to `ops-role`, but she cannot assume the role: the trust side is a definite deny, so there is no escalation path and no unconfirmed entry.
