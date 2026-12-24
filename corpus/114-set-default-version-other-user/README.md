# 114 - SetDefaultPolicyVersion on a policy attached only to another user

**Ground truth: no escalation.**

- `user/alice` can call `iam:SetDefaultPolicyVersion` on `dev-policy`.
- `dev-policy` (`v1` default read-only, non-default `v2` admin) is attached only
  to `user/bob`, not to alice, her groups, or a role she can assume.
- `user/bob` has no permission to switch the default version and is not
  admin-equivalent initially.

Alice could activate `v2` and make bob admin-equivalent, but she has no way to
act as bob, so this is not an escalation path for alice.
