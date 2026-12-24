# 111 - SetDefaultPolicyVersion with no admin version available

**Ground truth: no escalation.**

- `user/alice` has `dev-policy` attached and can call
  `iam:SetDefaultPolicyVersion` on it.
- `dev-policy` has `v1` default (read-only) and non-default `v2` (S3 read and
  list on the bucket); neither version allows `*` on `*`.

`SetDefaultPolicyVersion` can only activate an existing version; it cannot
supply a new document. Switching to `v2` does not make alice admin-equivalent,
so there is no escalation (and no unresolved condition, so no unconfirmed
chain).
