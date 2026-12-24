# 072 — PassRole behind an unresolved condition

**Ground truth: no confirmed escalation; one unconfirmed chain.**

- `user/alice` may call `iam:PassRole` on `role/ec2-admin` only with `Condition: StringEquals aws:PrincipalTag/team = platform`, and may call `ec2:RunInstances` on `*`.
- `role/ec2-admin` trusts `ec2.amazonaws.com`.

The rules evaluate identity policies without a request context, so the PassRole condition is `UNKNOWN` while the launch and trust steps are `ALLOW`. With no DENY, the chain is reported under `unconfirmed`.
