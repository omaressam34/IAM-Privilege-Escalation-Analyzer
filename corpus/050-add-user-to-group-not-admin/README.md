# 050 — AddUserToGroup on a group that is not admin-equivalent

**Ground truth: no escalation.**

- `user/frank` may call `iam:AddUserToGroup` on `group/developers`.
- `developers` has only read-only S3 access.

After frank adds himself to `developers`, the post-addition probe for `*` on `*` is denied, so no edge is produced.
