# 027 — Role self-escalation through CreatePolicyVersion, inherited by a caller

**Ground truth: escalation** (two findings).

- `role/ops-role` has `ops-policy` attached and an inline allow for `iam:CreatePolicyVersion` on `ops-policy`. The role is not admin-equivalent today.
- `user/kate` may call `sts:AssumeRole` on `ops-role`, and `ops-role`'s trust policy allows `user/kate`.

`role/ops-role` can rewrite `ops-policy` to allow `*` on `*` and become admin-equivalent (`role:ops-role` → `admin-equivalent`, `PE-CREATE-POLICY-VERSION`). Kate can assume the role and inherit that escalation, so a second finding reports `user:kate` → `admin-equivalent` with path `user:kate -> role:ops-role -> admin-equivalent` (first edge `PE-ASSUME-ROLE`, second edge `PE-CREATE-POLICY-VERSION`; the top-level `rule` is the first edge's rule, as documented).
