# 095 — A role creates an access key for an admin user

**Ground truth: escalation** (`role:ops-role` → `user:admin-user`, `PE-CREATE-ACCESS-KEY`).

- `role/ops-role` may call `iam:CreateAccessKey` on `user/admin-user`.
- `user/admin-user` is admin-equivalent.

Code running with `ops-role` credentials can create an access key for the admin user and pivot to it. The rule accepts any principal as caller, so role sources are reported too.
