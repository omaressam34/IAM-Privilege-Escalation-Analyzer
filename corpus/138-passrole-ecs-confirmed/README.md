# 138 — PassRole to an admin task role via Amazon ECS

**Ground truth: escalation** (`user:alice` → `role:ecs-admin`, `PE-PASSROLE-ECS`).

- `role/ecs-admin` is admin-equivalent and trusts `ecs-tasks.amazonaws.com`.
- `user/alice` may call `iam:PassRole` on the role's ARN, `ecs:RegisterTaskDefinition` on `*`, and `ecs:RunTask` on `*`.

Alice registers a task definition whose task role is the passed admin role and runs it; containers execute with that role's credentials. RegisterTaskDefinition is modeled because existing task definitions are not part of the snapshot.
