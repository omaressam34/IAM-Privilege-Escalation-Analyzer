# 058 — Rewriting the trust policy is explicitly denied

**Ground truth: no escalation.**

- `user/alice` has an explicit deny for `iam:UpdateAssumeRolePolicy` on `*`, and the role's trust policy does not allow her.

The first step is DENY, so the candidate is disqualified.
