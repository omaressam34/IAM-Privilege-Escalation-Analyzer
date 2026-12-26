# 139 — PassRole to an admin task role via ECS behind an unresolved condition

**Ground truth: no confirmed escalation; one unconfirmed chain.**

- `role/ecs-admin` is admin-equivalent and trusts `ecs-tasks.amazonaws.com`.
- `user/alice` may call `iam:PassRole` on the role and `ecs:RegisterTaskDefinition` on `*`.
- `ecs:RunTask` is allowed only when `aws:PrincipalTag/team = platform` (`Condition: StringEquals`).

Without a request context the RunTask step is `UNKNOWN` while the other steps are `ALLOW`; with no `DENY`, the chain is reported under `unconfirmed`. Supplying `aws:PrincipalTag/team=platform` confirms it.
