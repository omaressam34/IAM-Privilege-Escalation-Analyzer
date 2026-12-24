# 064 — Permission boundary blocks the sts:AssumeRole step

**Ground truth: no escalation.**

- `user/erin` may call `iam:UpdateAssumeRolePolicy` and `sts:AssumeRole` on `role/admin-role`.
- Her permission boundary allows only `iam:UpdateAssumeRolePolicy`.

The boundary filters out the identity `sts:AssumeRole` allow, so the assume step is DENY and the candidate is disqualified even though erin could rewrite the trust policy.
