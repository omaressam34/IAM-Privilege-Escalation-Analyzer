# 052 — Permission boundary blocks the result of joining an admin group

**Ground truth: no escalation.**

- `user/heidi` may call `iam:AddUserToGroup` on `*` (her boundary allows `iam:AddUserToGroup` and `s3:GetObject`).
- Her permission boundary does not allow `*` on `*`.

Even after heidi adds herself to `admins`, the boundary filters out `*` on `*`, so the post-addition probe returns DENY and no escalation is reported.
