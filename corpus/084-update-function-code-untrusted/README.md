# 084 — Function role does not trust lambda.amazonaws.com

**Ground truth: no escalation.**

- Lambda function `reports` is declared with `role/lambda-admin`, which is admin-equivalent, but its trust policy only allows `ec2.amazonaws.com`.
- `user/judy` may update and invoke the function.

A Lambda function's execution role must trust `lambda.amazonaws.com`; with that trust step DENY (for example, a stale or misconfigured snapshot), the rule does not confirm the chain.
