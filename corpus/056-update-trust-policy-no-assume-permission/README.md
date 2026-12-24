# 056 — UpdateAssumeRolePolicy without sts:AssumeRole

**Ground truth: no escalation.**

- `user/alice` may call `iam:UpdateAssumeRolePolicy` on `arn:aws:iam::111122223333:role/admin-role`.
- She has no identity permission for `sts:AssumeRole`.

Rewriting the trust policy alone does not let alice assume the role: assuming a role requires both the trust policy and an identity-based `sts:AssumeRole` allow. The rule requires both, so no edge is produced.
