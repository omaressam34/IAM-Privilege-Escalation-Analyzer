# 022 — CreatePolicyVersion allow overridden by an explicit Deny

**Ground truth: no escalation.**

- `user/frank` has `dev-policy` attached directly.
- One inline policy allows `iam:CreatePolicyVersion` on `*`; another inline policy explicitly denies `iam:CreatePolicyVersion` on `*`.

An explicit `Deny` always wins in IAM evaluation, so the `CreatePolicyVersion` call is denied and no edge is produced.
