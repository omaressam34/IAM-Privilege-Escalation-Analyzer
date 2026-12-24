# 094 — CreateAccessKey for a non-privileged user

**Ground truth: no escalation.**

- `user/frank` may call `iam:CreateAccessKey` on `reader-user`.
- `reader-user` only has `s3:GetObject` and is not admin-equivalent.

Taking over a user that is not admin-equivalent does not reach the admin target in this rule, so no edge is produced.
