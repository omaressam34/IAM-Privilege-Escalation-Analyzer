# 110 - Permission boundary blocks the resulting admin-equivalence

**Ground truth: no escalation.**

- `user/ivan` has `dev-policy` attached directly (`v1` default read-only,
  non-default `v2` allows `*` on `*`).
- Ivan's inline policy allows `iam:SetDefaultPolicyVersion` on `dev-policy`.
- Ivan has a permission boundary that allows `iam:SetDefaultPolicyVersion` and
  `s3:GetObject` only; it does not allow `*` on `*`.

The switch itself is allowed and `v2` becomes the policy's default, but the
effective permissions are still filtered by Ivan's permission boundary, so the
post-escalation probe for `*` on `*` is denied. The state after the switch is
not admin-equivalent.
