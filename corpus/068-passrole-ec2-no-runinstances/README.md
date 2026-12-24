# 068 — PassRole without ec2:RunInstances

**Ground truth: no escalation.**

- `user/alice` may pass `role/ec2-admin` to EC2 (`iam:PassRole` allow), but has no `ec2:RunInstances` permission.

Without permission to launch an instance, the passed role cannot be used. The launch step is DENY, so no edge is produced.
