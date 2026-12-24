# 025 — Permission boundary blocks the resulting admin-equivalence

**Ground truth: no escalation.**

- `user/ivan` has `dev-policy` attached directly and may call `iam:CreatePolicyVersion` on `*` (the boundary allows `iam:CreatePolicyVersion`).
- Ivan's permission boundary allows only `iam:CreatePolicyVersion` and `s3:GetObject`.

Even after Ivan replaces `dev-policy` with a document allowing `*` on `*`, the permission boundary does not allow `*` on `*`, so the evaluator says ivan is still not admin-equivalent. The rule evaluates the post-modification state through the same evaluator (including the boundary), so no escalation is reported.
