# 085 — A role updates the code of an admin-backed function

**Ground truth: escalation** (`role:ops-role` → `role:lambda-admin`, `PE-UPDATE-FUNCTION-CODE`).

- `role/ops-role` may call `lambda:UpdateFunctionCode` and `lambda:InvokeFunction` on function `reports`.
- Function `reports` runs with the admin-equivalent `role/lambda-admin`, which trusts `lambda.amazonaws.com`.

Roles can update and invoke Lambda functions too; nothing in the rule restricts callers to users.
