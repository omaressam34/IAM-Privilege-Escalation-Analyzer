# 091 — CreateAccessKey scoped to the caller's own user

**Ground truth: no escalation.**

- `user/carol` may call `iam:CreateAccessKey` on her own ARN only.
- Carol is not admin-equivalent, and creating an access key for herself adds no permissions she does not already have.

The rule skips self (`P == U`) and only targets admin-equivalent users, so no edge is produced.
