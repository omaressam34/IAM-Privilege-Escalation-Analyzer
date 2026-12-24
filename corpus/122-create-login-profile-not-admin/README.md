# 122 - CreateLoginProfile for a non-privileged user

**Ground truth: no escalation.**

- `user/alice` may call `iam:CreateLoginProfile` on `user/reader-user`.
- `user/reader-user` has no login profile but only read-only S3 access; it is
  not admin-equivalent.

Taking over a non-privileged user's console login does not give alice
admin-equivalent permissions by itself, so the rule reports no edge.
