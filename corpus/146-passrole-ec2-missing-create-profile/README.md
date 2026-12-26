# 146 — PassRole + EC2 RunInstances without instance-profile creation permissions

**Ground truth: no escalation.**

- The snapshot explicitly has `instance_profiles: {}` (strict profile mode), and `role/ec2-admin` has no instance profile.
- `user/alice` may call `iam:PassRole` on the role and `ec2:RunInstances` on `*`, but cannot call `iam:CreateInstanceProfile` or `iam:AddRoleToInstanceProfile`.

An EC2 instance cannot be launched with a role that is not attached to an instance profile. The required profile-creation steps are implicitly denied, so the chain is disqualified.
