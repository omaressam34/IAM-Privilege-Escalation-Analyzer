# 065 — UpdateAssumeRolePolicy and sts:AssumeRole scoped to different roles

**Ground truth: no escalation.**

- `user/frank` may rewrite the trust policy of `role/admin-role`, but his `sts:AssumeRole` allow is scoped to `role/other-role`.
- `other-role` is trusted by the account root and is not admin-equivalent; `admin-role` is admin-equivalent but not trusted by frank.

`PE-ASSUME-ROLE` produces an edge `user:frank → role:other-role`, which leads nowhere. For `admin-role`, the identity `sts:AssumeRole` check is DENY because the resource is `other-role`, so `PE-UPDATE-TRUST-POLICY` does not produce an edge.
