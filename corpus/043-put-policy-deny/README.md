# 043 — PutUserPolicy allow overridden by an explicit Deny

**Ground truth: no escalation.**

- `user/frank` has an inline allow for `iam:PutUserPolicy` on his own ARN, and another inline policy that explicitly denies `iam:PutUserPolicy` on `*`.

The explicit deny wins, so the write is denied and no edge is produced.
