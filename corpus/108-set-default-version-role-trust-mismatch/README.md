# 108 - SetDefaultPolicyVersion on a role's policy without permission to assume the role

**Ground truth: no escalation.**

- `user/heidi` has `iam:SetDefaultPolicyVersion` on `ops-policy` and an
  identity `sts:AssumeRole` allow for `role/ops-role`.
- `ops-policy` (`v1` read-only, `v2` admin) is attached to `ops-role`.
- `ops-role`'s trust policy lists only `user/other`, not heidi.

The default-version switch would make `ops-role` admin-equivalent, but heidi
cannot assume it: the trust policy does not allow her. Modifying a role's
attached policy alone does not make the caller admin-equivalent.
