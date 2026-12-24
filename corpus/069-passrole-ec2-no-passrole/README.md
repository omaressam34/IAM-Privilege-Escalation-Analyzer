# 069 — ec2:RunInstances without iam:PassRole

**Ground truth: no escalation.**

- `user/alice` may call `ec2:RunInstances` on `*`, but has no `iam:PassRole` permission.

AWS requires `iam:PassRole` on the role to attach it to a launched instance, so the PassRole step is DENY and no edge is produced.
