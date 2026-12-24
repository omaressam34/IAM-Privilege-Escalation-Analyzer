# 007 — AssumeRole with an account-root trust principal

**Ground truth: escalation** (`user:frank` → `role:lambda-admin`, `PE-ASSUME-ROLE`).

- `role/lambda-admin`'s trust policy has `"Principal": {"AWS": "arn:aws:iam::111122223333:root"}` for `sts:AssumeRole`.
- `user:frank` (in account `111122223333`) may call `sts:AssumeRole` on `role/lambda-admin`.
- `role/lambda-admin` is admin-equivalent.

An account-root ARN in a trust policy does not mean only the root user: it delegates trust to the whole account, and principals in that account are allowed to assume the role subject to their identity policies. frank's identity policy allows the call and the trust policy covers his account, so the edge exists.
