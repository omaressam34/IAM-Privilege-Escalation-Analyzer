# 063 — Rewriting trust of a role that is not admin-equivalent

**Ground truth: no escalation.**

- `user/dave` may call `iam:UpdateAssumeRolePolicy` and `sts:AssumeRole` on `role/readonly-role`.
- `readonly-role` only has read-only S3 access and no further escalation path.

The rule emits an edge `user:dave → role:readonly-role`, but the role is not a privileged target and the graph has no path from it to `admin-equivalent`, so no finding is reported.
