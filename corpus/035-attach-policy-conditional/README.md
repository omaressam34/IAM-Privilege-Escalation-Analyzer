# 035 — AttachUserPolicy behind an unresolved condition

**Ground truth: no confirmed escalation; one unconfirmed chain.**

- `user/judy` has an inline allow for `iam:AttachUserPolicy` on her own user ARN, with `Condition: StringEquals aws:PrincipalTag/team = platform`.
- The rules evaluate identity policies without a request context, so the condition is `UNKNOWN`.

If the tag matches, judy can attach `AdministratorAccess` to herself; if not, she cannot. Nothing is definitely denied, so the edge is reported under `unconfirmed`.
