# 124 - Caller permission boundary blocks CreateLoginProfile

**Ground truth: no escalation.**

- `user/grace` has an inline allow for `iam:CreateLoginProfile` on
  `user/admin-user`, but her permission boundary allows only `s3:GetObject`.
- `user/admin-user` is admin-equivalent and has no login profile.

The permission boundary filters grace's effective permissions, so the
evaluator returns `DENY` for `iam:CreateLoginProfile`. The inline allow alone
does not take effect.
