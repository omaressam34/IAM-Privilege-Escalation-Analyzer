# 118 - UpdateLoginProfile for an admin-equivalent user with a login profile

**Ground truth: escalation** (`user:alice` -> `user:admin-user`, `PE-UPDATE-LOGIN-PROFILE`).

- `user/alice` may call `iam:UpdateLoginProfile` on `user/admin-user`.
- `user/admin-user` allows `*` on `*` and already has a login profile
  (`login_profile: true`).

`iam:UpdateLoginProfile` changes the console password of an existing login
profile. Alice can set a new password for `admin-user` and sign in to the AWS
console as that admin-equivalent user, so the edge points to
`user:admin-user`.
