# 074 — A role passes an admin EC2 role to an instance

**Ground truth: escalation** (`role:ops-role` → `role:ec2-admin`, `PE-PASSROLE-EC2`).

- `role/ops-role` may call `iam:PassRole` on `role/ec2-admin` and `ec2:RunInstances` on `*`.
- `role/ec2-admin` is admin-equivalent and trusts `ec2.amazonaws.com`.

Roles can call `iam:PassRole` and `ec2:RunInstances` too; nothing in the rule restricts callers to users.
