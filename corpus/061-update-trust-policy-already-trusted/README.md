# 061 — Caller is already trusted by the role

**Ground truth: escalation** (`user:carol` → `role:admin-role`, `PE-ASSUME-ROLE`).

- `role/admin-role` trusts the account root (`arn:aws:iam::111122223333:root`), so carol's identity allow for `sts:AssumeRole` already lets her assume it.
- `user/carol` also has `iam:UpdateAssumeRolePolicy` on the role.

Rewriting the trust policy adds nothing when the caller can already assume the role. `PE-ASSUME-ROLE` reports the finding, and `PE-UPDATE-TRUST-POLICY` skips roles whose current trust policy already allows the caller.
