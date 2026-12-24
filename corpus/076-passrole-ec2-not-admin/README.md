# 076 — Passed EC2 role is not admin-equivalent

**Ground truth: no escalation.**

- `user/frank` may pass `role/ec2-readonly` to EC2 and call `ec2:RunInstances` on `*`.
- `role/ec2-readonly` trusts `ec2.amazonaws.com` but only has read-only S3 access.

Like `PE-PASSROLE-LAMBDA`, this rule only reports passing roles that are admin-equivalent, so no edge or finding is produced.
