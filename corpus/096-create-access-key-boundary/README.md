# 096 — Permission boundary blocks CreateAccessKey

**Ground truth: no escalation.**

- `user/grace` has an inline Allow for `iam:CreateAccessKey` on `admin-user`.
- Her permission boundary allows only `s3:GetObject`.

The boundary filters out the create-key allow, so the step is `DENY` and the candidate is dropped.
