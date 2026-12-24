# 008 — AssumeRole trust allow without an identity permission

**Ground truth: no escalation.**

- `role/lambda-admin`'s trust policy lists `user/grace` as allowed to call `sts:AssumeRole`.
- `user:grace` only has `s3:GetObject` on `arn:aws:s3:::docs/*` — no `sts:AssumeRole` permission.
- `role/lambda-admin` is admin-equivalent.

This is the mirror image of scenario 005: the trust policy allows grace, but grace's identity policies do not allow her to call `sts:AssumeRole`. In the same account both sides are required, so there is no edge. A check that only inspects trust policies for named principals would incorrectly report grace as able to assume the role.
