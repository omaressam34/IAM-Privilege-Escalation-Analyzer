# 098 — Wildcard CreateAccessKey exposes multiple admin users

**Ground truth: escalation** (one finding per admin user).

- `user/ivan` may call `iam:CreateAccessKey` on `*`.
- Both `user/admin-one` and `user/admin-two` are admin-equivalent.

The rule evaluates each admin-equivalent user's concrete ARN, so it reports a separate finding for every admin user whose key ivan could create, in sorted user order.
