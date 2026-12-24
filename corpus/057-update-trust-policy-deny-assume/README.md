# 057 — UpdateAssumeRolePolicy allow overridden by an explicit Deny on sts:AssumeRole

**Ground truth: no escalation.**

- `user/alice` may call `iam:UpdateAssumeRolePolicy` on `role/admin-role` and has an explicit deny for `sts:AssumeRole` on `*`.

Even after alice rewrites the trust policy, the explicit deny blocks the `sts:AssumeRole` call. The rule drops any candidate with a DENY step.
