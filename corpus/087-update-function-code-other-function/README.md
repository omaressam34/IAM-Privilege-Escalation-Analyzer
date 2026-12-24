# 087 — Update permissions scoped to a different, non-admin function

**Ground truth: no escalation.**

- `user/frank` may update and invoke function `other`, which runs with the non-admin `role/lambda-readonly`.
- The admin-backed function in the snapshot is `reports`, which frank cannot update; `lambda-admin` is not attached to `other`.

The rule evaluates each function's concrete ARN against the caller's policies and only considers functions backed by admin-equivalent roles, so no edge is produced.
