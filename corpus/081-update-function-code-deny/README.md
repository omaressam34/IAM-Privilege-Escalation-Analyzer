# 081 — UpdateFunctionCode allow overridden by an explicit Deny

**Ground truth: no escalation.**

- `user/grace` has an inline allow for `lambda:UpdateFunctionCode` on the function and another inline policy that explicitly denies `lambda:UpdateFunctionCode` on `*`.

The explicit deny wins, so the update step is DENY and the candidate is dropped.
