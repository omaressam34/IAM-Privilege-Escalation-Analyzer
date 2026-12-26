# 147 — UpdateFunctionCode on a triggered Lambda function without InvokeFunction

**Ground truth: escalation** (`user:alice` → `role:lambda-admin`, `PE-UPDATE-FUNCTION-CODE`).

- `role/lambda-admin` is admin-equivalent and trusts `lambda.amazonaws.com`.
- The snapshot's `functions` entry binds `reports` to `lambda-admin` and declares an existing trigger `events:rule/nightly`.
- `user/alice` may call `lambda:UpdateFunctionCode` on the function ARN but has no `lambda:InvokeFunction` permission.

Once Alice replaces the function code, the existing trigger invokes it on its next event without any caller Invoke permission. The rule represents the invocation as a synthetic `ALLOW` step justified by the trigger.
