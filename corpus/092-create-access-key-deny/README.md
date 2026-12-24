# 092 — CreateAccessKey allow overridden by an explicit Deny

**Ground truth: no escalation.**

- `user/dave` has an Allow for `iam:CreateAccessKey` on `admin-user` aimed at the admin user.
- A separate statement explicitly Denies `iam:CreateAccessKey` on `*`.

Explicit Deny wins, so the create-key step is `DENY` and the rule drops the candidate.
