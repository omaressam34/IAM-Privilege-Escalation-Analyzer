# 051 — AddUserToGroup allow overridden by an explicit Deny

**Ground truth: no escalation.**

- `user/grace` has an inline allow for `iam:AddUserToGroup` on `group/admins` and another inline policy that explicitly denies `iam:AddUserToGroup` on `*`.

The explicit deny wins, so the call is denied and no edge is produced.
