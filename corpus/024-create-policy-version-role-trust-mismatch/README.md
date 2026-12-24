# 024 — CreatePolicyVersion on a role's policy without permission to assume the role

**Ground truth: no escalation.**

- `user/heidi` may call `iam:CreatePolicyVersion` on `ops-policy`, which is attached to `role/ops-role`.
- Heidi's identity policy allows `sts:AssumeRole` on `role/ops-role`.
- `ops-role`'s trust policy allows only `user/other`, not heidi.

Heidi could modify `ops-policy` so that `ops-role` becomes admin-equivalent, but she cannot assume `ops-role`: the trust side is a definite deny, so there is no escalation path for her (and no unconfirmed entry, because nothing depends on an unresolved condition).
