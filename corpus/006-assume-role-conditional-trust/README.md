# 006 — AssumeRole with a conditional trust policy

**Ground truth: no confirmed escalation; one unconfirmed chain.**

- `user:carol` may call `sts:AssumeRole` on `role/lambda-admin`.
- `role/lambda-admin` trusts `user/carol`, but the trust statement has a `Condition` (`StringEquals` on `aws:PrincipalArn`).
- `role/lambda-admin` is admin-equivalent.

The identity side is a definite allow. The trust side depends on a condition: here the condition compares the caller's ARN with carol's ARN, which would in fact match for a real request, but the current evaluator does not evaluate condition operators yet. Because nothing is definitely denied, the chain is reported under `unconfirmed` for manual review instead of being reported as a confirmed escalation (or silently dropped).
