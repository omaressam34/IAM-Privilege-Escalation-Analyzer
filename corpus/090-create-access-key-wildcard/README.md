# 090 — CreateAccessKey allowed on a wildcard user ARN

**Ground truth: escalation** (`user:bob` → `user:admin-user`, `PE-CREATE-ACCESS-KEY`).

- `user/admin-user` is admin-equivalent.
- `user/bob` may call `iam:CreateAccessKey` on `arn:aws:iam::111122223333:user/*`.

The wildcard matches the concrete ARN of `admin-user`, so bob can create an access key for the admin user and use it.
