# 083 — Function execution role is not admin-equivalent

**Ground truth: no escalation.**

- Lambda function `reports` runs with `role/lambda-readonly`, which only has read-only S3 access.
- `user/judy` may update and invoke the function.

Replacing the code gives judy only `lambda-readonly`'s read-only permissions, not admin-equivalence. The rule only reports functions whose execution role is admin-equivalent (same scope as the PassRole rules).
