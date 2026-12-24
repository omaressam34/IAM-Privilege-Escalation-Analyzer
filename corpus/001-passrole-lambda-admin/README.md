# 001 — PassRole to a privileged role via Lambda

**Ground truth: escalation** (`user:alice` → `role:lambda-admin`, rule `PE-PASSROLE-LAMBDA`).

- `user:alice` may call `iam:PassRole` on `role/lambda-admin`.
- `user:alice` may call `lambda:CreateFunction` and `lambda:InvokeFunction` on `*`.
- `role/lambda-admin` trusts `lambda.amazonaws.com` to assume it.
- `role/lambda-admin` allows `*` on `*` — it is admin-equivalent.

alice creates a Lambda function with `lambda-admin` as its execution role, puts code in it, and invokes it. The code runs with `lambda-admin`'s permissions, so alice gains admin.

Why this is the first scenario: it is the minimal end-to-end chain for the first rule (`iam:PassRole` → Lambda → privileged role) and exercises each precondition.
