# 148 — UpdateFunctionCode on a triggered Lambda function with an explicit Deny on update

**Ground truth: no escalation.**

- `role/lambda-admin` is admin-equivalent, and function `reports` has an existing trigger and executes as that role.
- `user/alice` has an `Allow` and an explicit `Deny` for `lambda:UpdateFunctionCode` on the function.

The explicit `DENY` wins, so Alice cannot replace the code at all and the trigger cannot help; the chain is disqualified rather than reported as unconfirmed.
