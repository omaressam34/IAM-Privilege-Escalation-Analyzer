# 088 — Function role's Lambda trust policy has an unresolved condition

**Ground truth: no confirmed escalation; one unconfirmed chain.**

- Lambda function `reports` runs with `role/lambda-admin`, which is admin-equivalent.
- `role/lambda-admin` trusts `lambda.amazonaws.com` only under `Condition: StringEquals aws:SourceAccount = 111122223333`.
- `user/judy` may update and invoke the function.

The trust condition cannot be evaluated without a request context, so the trust step is `UNKNOWN` while update and invoke are `ALLOW`. With no DENY, the chain is reported under `unconfirmed`.
