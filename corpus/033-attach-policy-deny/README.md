# 033 — AttachUserPolicy allow overridden by an explicit Deny

**Ground truth: no escalation.**

- `user/frank` has an inline allow for `iam:AttachUserPolicy` on his own ARN, and another inline policy that explicitly denies `iam:AttachUserPolicy` on `*`.

The explicit deny wins in IAM evaluation, so the attach call is denied and no edge is produced.
