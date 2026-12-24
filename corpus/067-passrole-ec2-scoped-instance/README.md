# 067 — PassRole + ec2:RunInstances scoped to instance resources

**Ground truth: escalation** (`user:alice` → `role:ec2-admin`, `PE-PASSROLE-EC2`).

- `user/alice` may pass `role/ec2-admin` and has `ec2:RunInstances` on `arn:aws:ec2:us-east-1:111122223333:instance/*`.

The rule probes `ec2:RunInstances` on the account/region instance resource ARN, so an allow scoped to instance resources confirms the launch step. (Real `RunInstances` also requires permission on the AMI, subnet, security group and other request resources; this snapshot models only the instance resource — see limitations.)
