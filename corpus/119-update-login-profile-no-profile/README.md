# 119 - UpdateLoginProfile when the target has no login profile

**Ground truth: no escalation.**

- `user/alice` may call `iam:UpdateLoginProfile` on `user/admin-user`.
- `user/admin-user` is admin-equivalent but has no login profile
  (`login_profile: false`).

`iam:UpdateLoginProfile` fails with `NoSuchEntity` when the user has no login
profile; creating one requires `iam:CreateLoginProfile`, which alice does not
have. The two login-profile actions are not interchangeable.
