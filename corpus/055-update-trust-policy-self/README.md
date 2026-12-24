# 055 — Rewrite an admin role's trust policy and assume it

**Ground truth: escalation** (`user:alice` → `role:admin-role`, `PE-UPDATE-TRUST-POLICY`).

- `role/admin-role` has an inline policy allowing `*` on `*`; its trust policy only trusts account `999988887777`, so alice cannot assume it today.
- `user/alice` has an inline allow for `iam:UpdateAssumeRolePolicy` and `sts:AssumeRole` on `arn:aws:iam::111122223333:role/admin-role`.

Alice can replace the role's trust policy with one that allows her, then call `sts:AssumeRole` (which her identity policy already allows). Both sides of the assumption are now in place and she becomes `role/admin-role`; the target role is admin-equivalent.
