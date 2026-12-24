# 070 — Target role does not trust ec2.amazonaws.com

**Ground truth: no escalation.**

- `user/alice` has `iam:PassRole` on `role/ec2-admin` and `ec2:RunInstances` on `*`.
- `role/ec2-admin`'s trust policy only allows `lambda.amazonaws.com`, not `ec2.amazonaws.com`.

EC2 cannot assume the role, so an instance launched with this role cannot receive its credentials. The trust step is DENY and no edge is produced.
