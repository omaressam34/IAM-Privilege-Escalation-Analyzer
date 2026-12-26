# 137 — PassRole to an admin role via Glue without StartJobRun

**Ground truth: no escalation.**

- `user/alice` may call `iam:PassRole` on `role/glue-admin` and `glue:CreateJob` on `*`.
- `role/glue-admin` is admin-equivalent and trusts `glue.amazonaws.com`.
- Alice cannot start a Glue job (`glue:StartJobRun` is not allowed).

Creating a job definition alone does not execute code with the role, so the missing start step is implicitly denied and the chain is disqualified.
