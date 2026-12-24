# 120 - CreateLoginProfile allow overridden by an explicit Deny

**Ground truth: no escalation.**

- `user/alice` has an `Allow` and an explicit `Deny` for
  `iam:CreateLoginProfile` on `user/admin-user`.
- `user/admin-user` is admin-equivalent and has no login profile.

An explicit `Deny` overrides the allow, so the evaluator returns `DENY` for the
create call. Alice cannot create the login profile.
