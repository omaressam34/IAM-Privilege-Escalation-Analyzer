# 071 — ec2:RunInstances allow overridden by an explicit Deny

**Ground truth: no escalation.**

- `user/alice` has an inline allow for `ec2:RunInstances` on `*` and another inline policy that explicitly denies `ec2:RunInstances` on `*`.

The explicit deny wins, so the launch step is DENY and the candidate is dropped.
