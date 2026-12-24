# 073 — ec2:RunInstances scoped to an AMI resource only

**Ground truth: no escalation.**

- `user/alice` may pass `role/ec2-admin`, but her `ec2:RunInstances` allow is scoped to the single AMI `arn:aws:ec2:us-east-1:111122223333:image/ami-0123456789abcdef0`.

The rule probes `ec2:RunInstances` against the instance resource ARN (`arn:aws:ec2:us-east-1:111122223333:instance/*`). The AMI-scoped allow does not cover instance resources, so the launch step is DENY. Real `RunInstances` also requires permission on instance resources (alongside the AMI and networking resources), so the AMI-only policy could not launch an instance.
