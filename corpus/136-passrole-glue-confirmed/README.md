# 136 — PassRole to an admin role via AWS Glue CreateJob and StartJobRun

**Ground truth: escalation** (`user:alice` → `role:glue-admin`, `PE-PASSROLE-GLUE`).

- `role/glue-admin` is admin-equivalent and trusts `glue.amazonaws.com`.
- `user:alice` may call `iam:PassRole` on the role's ARN, `glue:CreateJob` on `*`, and `glue:StartJobRun` on `*`.

Alice creates a Glue job configured with the passed admin role and starts it; the job script runs with the role's credentials. The rule models all three permissions plus the Glue trust relation.
