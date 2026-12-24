# 066 — PassRole + ec2:RunInstances to an admin EC2 role

**Ground truth: escalation** (`user:alice` → `role:ec2-admin`, `PE-PASSROLE-EC2`).

- `role/ec2-admin` is admin-equivalent and trusts `ec2.amazonaws.com`.
- `user/alice` may call `iam:PassRole` on `arn:aws:iam::111122223333:role/ec2-admin` and has `ec2:RunInstances` on `*`.

Alice can launch an EC2 instance with an instance profile backed by `ec2-admin` and run code on it (via user data at launch) to obtain the role's admin credentials.
