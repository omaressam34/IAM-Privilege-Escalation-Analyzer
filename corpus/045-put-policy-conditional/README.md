# 045 — PutUserPolicy behind an unresolved condition

**Ground truth: no confirmed escalation; one unconfirmed chain.**

- `user/judy` has an inline allow for `iam:PutUserPolicy` on her own user ARN with `Condition: StringEquals aws:PrincipalTag/team = platform`.
- Identity policies are evaluated without a request context, so the condition is `UNKNOWN`.

If the tag matches, judy can write an inline admin policy on herself; if not, she cannot. The edge is reported under `unconfirmed`.
