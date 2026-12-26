# 144 — PassRole + EC2 RunInstances with an existing instance profile

**Ground truth: escalation** (`user:alice` → `role:ec2-admin`, `PE-PASSROLE-EC2`).

- The snapshot explicitly lists `instance_profiles: {"ec2-admin-profile": "ec2-admin"}`.
- `role/ec2-admin` is admin-equivalent and trusts `ec2.amazonaws.com`.
- `user/alice` may call `iam:PassRole` on the role and `ec2:RunInstances` on `*`.

Because the role already has an instance profile, only PassRole, RunInstances, and the EC2 trust relation are required. Alice launches an instance with that profile and runs user data to retrieve the role's credentials.
