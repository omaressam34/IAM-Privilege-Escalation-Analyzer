# 059 — UpdateAssumeRolePolicy behind an unresolved condition

**Ground truth: no confirmed escalation; one unconfirmed chain.**

- `user/alice` may call `iam:UpdateAssumeRolePolicy` on `role/admin-role` only with `Condition: StringEquals aws:PrincipalTag/team = platform`, and has an unconditional allow for `sts:AssumeRole` on the role.

The rules evaluate without a request context, so the condition is `UNKNOWN` while the identity `sts:AssumeRole` allow and the rewritten trust side are known. With no DENY, the chain is reported under `unconfirmed`.
