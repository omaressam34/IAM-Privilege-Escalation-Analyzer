# 053 — AddUserToGroup behind an unresolved condition

**Ground truth: no confirmed escalation; one unconfirmed chain.**

- `user/ivan` has an inline allow for `iam:AddUserToGroup` on `group/admins` with `Condition: StringEquals aws:PrincipalTag/team = platform`.
- The rules evaluate identity policies without a request context, so the condition is `UNKNOWN`.

If the tag matches, ivan can join `admins` and become admin-equivalent; if not, he cannot. The edge is reported under `unconfirmed`.
