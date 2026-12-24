# 115 - CreateLoginProfile for an admin-equivalent user without a login profile

**Ground truth: escalation** (`user:alice` -> `user:admin-user`, `PE-CREATE-LOGIN-PROFILE`).

- `user/alice` may call `iam:CreateLoginProfile` on
  `arn:aws:iam::111122223333:user/admin-user`.
- `user/admin-user` allows `*` on `*` (no boundary or deny) and has no login
  profile (`login_profile: false`).
- Alice is not admin-equivalent today.

`iam:CreateLoginProfile` creates a console password for an IAM user that has no
login profile yet. Alice can choose a password for `admin-user` and sign in to
the AWS console as that admin-equivalent user, so the edge points to
`user:admin-user`.
