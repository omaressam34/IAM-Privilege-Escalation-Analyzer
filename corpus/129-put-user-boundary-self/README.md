# 129 — PutUserPermissionsBoundary replaces the caller's restrictive boundary

**Ground truth: escalation** (`user:alice` → `admin-equivalent`, `PE-MODIFY-PERMISSIONS-BOUNDARY`).

- `user/alice` has an inline policy allowing `*` on `*`, but her permission boundary only allows `s3:GetObject` and `iam:PutUserPermissionsBoundary` on her own ARN, so she is not admin-equivalent today.
- She is allowed to call `iam:PutUserPermissionsBoundary` on `arn:aws:iam::111122223333:user/alice`.

Replacing her boundary with a permissive `Allow * on *` policy removes the cap; the evaluator then confirms `user:alice` is admin-equivalent from her own identity policies. Explicit denies would still apply.
