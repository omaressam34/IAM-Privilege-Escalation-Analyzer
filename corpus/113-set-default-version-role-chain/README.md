# 113 - Role self-escalation through SetDefaultPolicyVersion, inherited by a caller

**Ground truth: escalation** (2 findings, 2 hops).

- `role/ops-role` has `ops-policy` attached (`v1` default read-only, non-default
  `v2` admin) and an inline allow for `iam:SetDefaultPolicyVersion` on
  `ops-policy`.
- `user/kate` can assume `ops-role` (identity allow plus trust policy listing
  kate).

The role can switch the default version of its own attached policy and become
admin-equivalent. Kate then inherits that path by assuming the role. The rule
reports the role's self-escalation edge to `admin-equivalent`; the
`PE-ASSUME-ROLE` edge composes it into kate's two-hop finding.
