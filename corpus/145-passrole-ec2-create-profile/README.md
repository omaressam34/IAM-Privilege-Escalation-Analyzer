# 145 — PassRole + EC2 RunInstances with instance-profile creation permissions

**Ground truth: escalation** (`user:alice` → `role:ec2-admin`, `PE-PASSROLE-EC2`).

- The snapshot explicitly has `instance_profiles: {}`, so the target role has no existing profile and strict profile checks apply.
- `role/ec2-admin` is admin-equivalent and trusts `ec2.amazonaws.com`.
- `user/alice` may call `iam:PassRole` on the role, `ec2:RunInstances` on `*`, `iam:CreateInstanceProfile` on `*`, and `iam:AddRoleToInstanceProfile` on `*`.

Alice creates an instance profile, adds the admin role to it, launches an instance with that profile, and obtains the role's credentials from user data. The rule emits all five steps.
