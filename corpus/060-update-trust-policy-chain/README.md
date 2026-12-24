# 060 — Rewrite trust of a non-privileged role that can escalate itself

**Ground truth: escalation** (`user:bob` → `role:ops-role` → `admin-equivalent`; top-level rule `PE-UPDATE-TRUST-POLICY`, second edge `PE-PUT-POLICY`).

- `user/bob` may call `iam:UpdateAssumeRolePolicy` and `sts:AssumeRole` on `role/ops-role`, whose trust policy only trusts account `999988887777`.
- `role/ops-role` is not admin-equivalent, but its inline policy allows `iam:PutRolePolicy` on its own ARN, so `PE-PUT-POLICY` gives it an edge to `admin-equivalent`.

The graph composes the two edges: bob rewrites the trust policy and assumes `ops-role`, then (as `ops-role`) writes an inline admin policy on the role. The 4-step chain is reported with `PE-UPDATE-TRUST-POLICY` as the first edge.
