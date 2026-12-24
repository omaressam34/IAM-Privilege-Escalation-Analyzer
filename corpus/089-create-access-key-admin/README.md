# 089 — CreateAccessKey for an admin-equivalent user

**Ground truth: escalation** (`user:alice` → `user:admin-user`, `PE-CREATE-ACCESS-KEY`).

- `user/admin-user` is admin-equivalent (`Allow * on *`).
- `user/alice` may call `iam:CreateAccessKey` on `arn:aws:iam::111122223333:user/admin-user`.

Alice can create a new access key pair for `admin-user` and immediately use those programmatic credentials, which carry the admin user's permissions. The rule's steps are `iam:CreateAccessKey` on the user ARN and the synthetic credential-possession step for the created key.
