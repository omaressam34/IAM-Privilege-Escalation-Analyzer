# 077 — Update a Lambda function's code backed by an admin role

**Ground truth: escalation** (`user:alice` → `role:lambda-admin`, `PE-UPDATE-FUNCTION-CODE`).

- Lambda function `reports` (`arn:aws:lambda:us-east-1:111122223333:function:reports`) runs with `role/lambda-admin`, which is admin-equivalent and trusts `lambda.amazonaws.com`.
- `user/alice` may call `lambda:UpdateFunctionCode` and `lambda:InvokeFunction` on that function.

Alice can replace the function's code with code that runs under `lambda-admin`'s credentials and invoke it. The rule's steps are: `lambda:UpdateFunctionCode` on the function ARN, `lambda:InvokeFunction` on the function ARN, and the role trusting `lambda.amazonaws.com`.
