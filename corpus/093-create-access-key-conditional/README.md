# 093 — CreateAccessKey behind an unresolved condition

**Ground truth: no confirmed escalation; one unconfirmed chain.**

- `user/erin` may call `iam:CreateAccessKey` on `admin-user` only under `Condition: StringEquals aws:PrincipalAccount = 111122223333`.
- `user/admin-user` is admin-equivalent.

All rules are evaluated with an empty request context, so the condition cannot be resolved and the create-key step is `UNKNOWN`. With no `DENY`, the candidate is reported under `unconfirmed`.
