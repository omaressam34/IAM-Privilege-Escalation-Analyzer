# 106 - SetDefaultPolicyVersion on a managed policy attached to the caller's group

**Ground truth: escalation** (`user:bob` -> `admin-equivalent`, `PE-SET-DEFAULT-POLICY-VERSION`).

- `user/bob` is a member of group `devs`; the group has managed policy
  `dev-policy` attached (`v1` default is read-only, non-default `v2` is admin).
- Bob's inline policy allows `iam:SetDefaultPolicyVersion` on `dev-policy`.
- Bob is not admin-equivalent today.

Switching the default version to `v2` changes the policy document inherited
through the group, so Bob becomes admin-equivalent. The escalation is reported
against the user because the effective permissions come from group membership.
