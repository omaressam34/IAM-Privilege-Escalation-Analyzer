# 044 — Permission boundary blocks the result of writing an inline admin policy

**Ground truth: no escalation.**

- `user/ivan` may call `iam:PutUserPolicy` on `*` (his permission boundary allows `iam:PutUserPolicy` and `s3:GetObject`).
- His permission boundary does not allow `*` on `*`.

Even after ivan writes an inline `Allow * on *` policy on himself, the boundary filters out `*` on `*`, so the post-write evaluator probe returns DENY and the rule reports no escalation.
