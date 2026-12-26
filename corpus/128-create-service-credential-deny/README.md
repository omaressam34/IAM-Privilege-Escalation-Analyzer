# 128 — CreateServiceSpecificCredential allow overridden by an explicit Deny

**Ground truth: no escalation.**

- `user/admin-user` is admin-equivalent.
- `user/alice` has an `Allow` for `iam:CreateServiceSpecificCredential` on `admin-user`'s ARN and an explicit `Deny` for the same action on `*`.

The explicit `DENY` wins during evaluation, so the create step is denied and the candidate is disqualified instead of reported as unconfirmed.
