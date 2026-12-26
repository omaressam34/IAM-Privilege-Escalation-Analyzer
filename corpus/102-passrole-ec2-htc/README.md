# 102 — PassRole + EC2 RunInstances (Hacking The Cloud transcription)

**Ground truth: escalation** (`user:erin` → `role:ec2-admin`, `PE-PASSROLE-EC2`).

**Provenance:** [Hacking The Cloud — AWS IAM Privilege Escalation Techniques, section `iam:PassRole, ec2:RunInstances`](https://hackingthe.cloud/aws/exploitation/iam_privilege_escalation/#iampassrole-ec2runinstances) (accessed 2026-12-24).

The source describes the technique as: with `iam:PassRole` and `ec2:RunInstances`, "an adversary can create a new EC2 instance and pass a more privileged role to it," noting that "the instance profile must already exist," "the role that is being passed must have a trust policy allowing the EC2 service to assume it," and that user data can retrieve the instance's role credentials.

Transcription into the snapshot format:

- `role/ec2-admin` is admin-equivalent and trusts `ec2.amazonaws.com`.
- `user/erin` may `iam:PassRole` on `ec2-admin`'s ARN and `ec2:RunInstances` on the account/region instance resource ARN `arn:aws:ec2:us-east-1:111122223333:instance/*`.
- The snapshot lists an existing instance profile for the role: `"instance_profiles": {"ec2-admin-profile": "ec2-admin"}`, matching the source's requirement that "the instance profile must already exist".

Role and user names and the concrete resource ARNs are illustrative instances of the source's technique.
