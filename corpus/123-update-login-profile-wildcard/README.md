# 123 - UpdateLoginProfile on a wildcard user ARN

**Ground truth: escalation** (`user:alice` -> `user:admin-user`, `PE-UPDATE-LOGIN-PROFILE`).

- `user/alice` may call `iam:UpdateLoginProfile` on
  `arn:aws:iam::111122223333:user/*`.
- `user/admin-user` is admin-equivalent and has a login profile
  (`login_profile: true`).

The wildcard resource covers `admin-user`'s ARN. Alice can change the admin
user's console password and sign in as them.
