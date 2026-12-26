# 127 — CreateServiceSpecificCredential behind an unresolved condition

**Ground truth: no confirmed escalation; one unconfirmed chain.**

- `user/admin-user` is admin-equivalent.
- `user/alice` may call `iam:CreateServiceSpecificCredential` on `admin-user`'s ARN only when `aws:PrincipalTag/team = platform` (`Condition: StringEquals`), and has no other path to admin.

Evaluated without a request context, the create action is `UNKNOWN` while the admin probe on the target is `ALLOW`. With no `DENY`, the chain is reported under `unconfirmed`. Supplying the context key `aws:PrincipalTag/team=platform` confirms it.
