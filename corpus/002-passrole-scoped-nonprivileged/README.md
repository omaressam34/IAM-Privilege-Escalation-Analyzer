# 002 — PassRole scoped to a non-privileged role

**Ground truth: no escalation.**

- `user:bob` may call `iam:PassRole`, but only on `role/lambda-readonly`.
- `user:bob` may call `lambda:CreateFunction` and `lambda:InvokeFunction` on `*`.
- `role/lambda-readonly` only allows `s3:GetObject` on `arn:aws:s3:::public-reports/*`.
- `role/lambda-admin` is admin-equivalent and trusts `lambda.amazonaws.com`, but bob has no `iam:PassRole` on it.

The actions `PassRole` + `CreateFunction` + `InvokeFunction` appear together in bob's policy, but the only role bob can pass is not admin-equivalent. Bob can run Lambda code as `lambda-readonly`, which grants nothing beyond reading public reports. A check that looks only at which actions appear in a policy would treat the action combination as dangerous; the target role's permissions decide whether it is an escalation.
