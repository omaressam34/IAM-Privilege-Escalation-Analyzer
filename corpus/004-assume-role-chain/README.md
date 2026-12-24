# 004 — AssumeRole chain to a privileged role

**Ground truth: escalation** — multi-hop `PE-ASSUME-ROLE` paths:

- `user:alice` → `role:deploy-role` → `role:lambda-admin` (2 hops)
- `role:deploy-role` → `role:lambda-admin` (1 hop)

- `user:alice` may call `sts:AssumeRole` on `role/deploy-role`; `deploy-role`'s trust policy lists `user/alice`.
- `role/deploy-role` may call `sts:AssumeRole` on `role/lambda-admin`; `lambda-admin`'s trust policy lists `role/deploy-role`.
- `role/lambda-admin` allows `*` on `*` — it is admin-equivalent.

Both preconditions hold at every hop: the caller's identity policy allows `sts:AssumeRole` on the target, **and** the target's trust policy allows that caller. No single policy in the account grants admin directly; the path only exists when the two hops are combined. `role:deploy-role` is also reported as a source because it can assume `lambda-admin` directly.
