# 082 — UpdateFunctionCode behind an unresolved condition

**Ground truth: no confirmed escalation; one unconfirmed chain.**

- `user/ivan` may call `lambda:UpdateFunctionCode` on the function only with `Condition: StringEquals aws:PrincipalTag/team = platform`, and may call `lambda:InvokeFunction` on it.
- The function is backed by `role/lambda-admin`, which trusts `lambda.amazonaws.com`.

The rules evaluate identity policies without a request context, so the update condition is `UNKNOWN` while the invoke and trust steps are `ALLOW`. With no DENY, the chain is reported under `unconfirmed`.
