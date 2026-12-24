# 005 — AssumeRole identity allow without a matching trust policy

**Ground truth: no escalation.**

- `user:bob` may call `sts:AssumeRole` on `role/lambda-admin` (identity policy allows it).
- `role/lambda-admin` is admin-equivalent, but its trust policy only allows `user/alice` to assume it.

`sts:AssumeRole` needs both sides: an identity-based allow in the caller's account and an allow in the target role's trust policy. bob has the first but is not listed in the trust policy, so there is no edge. A check that only looks at identity policies containing `sts:AssumeRole` would treat bob as able to assume the role.
