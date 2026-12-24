# 097 — Multi-hop: assume a role, then create an access key for an admin user

**Ground truth: escalation** (two findings).

- `user/alice` may call `sts:AssumeRole` on `role/helper-role`, and `helper-role`'s trust policy lists `user/alice`.
- `role/helper-role` may call `iam:CreateAccessKey` on `user/admin-user`, who is admin-equivalent.

`helper-role` itself reaches `user/admin-user` via `PE-CREATE-ACCESS-KEY`, and the graph composes alice's `PE-ASSUME-ROLE` edge with it to reach the admin user in two hops.
