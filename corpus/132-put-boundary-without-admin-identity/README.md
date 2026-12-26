# 132 — PutUserPermissionsBoundary without admin identity permissions

**Ground truth: no escalation.**

- `user/alice` may call `iam:PutUserPermissionsBoundary` on her own ARN (allowed by both identity policy and current boundary).
- Her identity policy only grants `s3:GetObject` besides the boundary action; she has no admin permissions that the boundary is capping.

Even after replacing or deleting the boundary, probing `*` on `*` for `user:alice` returns an implicit deny, so the rule does not report a path. A permission boundary is a ceiling, not a source of permissions.
