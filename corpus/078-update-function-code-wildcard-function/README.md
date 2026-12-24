# 078 — UpdateFunctionCode on a wildcard function ARN

**Ground truth: escalation** (`user:bob` → `role:lambda-admin`, `PE-UPDATE-FUNCTION-CODE`).

- `user/bob` may call `lambda:UpdateFunctionCode` and `lambda:InvokeFunction` on `arn:aws:lambda:us-east-1:111122223333:function:*`.
- Lambda function `reports` is backed by the admin-equivalent `role/lambda-admin`, which trusts `lambda.amazonaws.com`.

The wildcard function ARN covers the concrete function ARN from the snapshot, so the chain is confirmed.
