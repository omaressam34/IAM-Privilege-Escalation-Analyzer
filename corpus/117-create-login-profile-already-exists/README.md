# 117 - CreateLoginProfile when the target already has a login profile

**Ground truth: no escalation.**

- `user/alice` may call `iam:CreateLoginProfile` on `user/admin-user`.
- `user/admin-user` is admin-equivalent but already has a login profile
  (`login_profile: true`).

`iam:CreateLoginProfile` fails with `EntityAlreadyExists` when the user already
has a login profile; changing the password requires `iam:UpdateLoginProfile`,
which alice does not have. No console credential can be created by alice.
