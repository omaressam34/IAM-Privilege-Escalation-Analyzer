# 023 — CreatePolicyVersion on a policy attached to a role the caller can assume

**Ground truth: escalation** (`user:grace` → `admin-equivalent`, `PE-CREATE-POLICY-VERSION`).

- `user/grace` may call `iam:CreatePolicyVersion` on `arn:aws:iam::111122223333:policy/ops-policy`.
- `ops-policy` is attached to `role/ops-role` (read-only S3 access).
- Grace's identity policy allows `sts:AssumeRole` on `role/ops-role`, and `ops-role`'s trust policy allows `user/grace`.
- `ops-role` is not admin-equivalent today, so `PE-ASSUME-ROLE` alone produces no finding.

Grace can create a new default version of `ops-policy` that allows `*` on `*`; `role/ops-role` then becomes admin-equivalent. She can assume that role (identity allow + trust allow), so she obtains admin-equivalent permissions. The single edge bundles the policy modification, the resulting admin-equivalence of the role, and the assumption of the role.
