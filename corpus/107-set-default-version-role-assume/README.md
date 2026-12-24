# 107 - SetDefaultPolicyVersion on a policy attached to a role the caller can assume

**Ground truth: escalation** (`user:grace` -> `admin-equivalent`, `PE-SET-DEFAULT-POLICY-VERSION`).

- `user/grace` can assume `role/ops-role` (identity `sts:AssumeRole` allow plus
  a trust policy listing grace).
- `ops-role` has managed policy `ops-policy` attached: `v1` default is
  read-only, non-default `v2` allows `*` on `*`.
- Grace's inline policy also allows `iam:SetDefaultPolicyVersion` on
  `ops-policy`.

Switching the default version makes `ops-role` admin-equivalent, and grace can
assume that role, so grace can reach admin-equivalent permissions. The rule
reports grace's self-escalation edge to `admin-equivalent`; the separate
`sts:AssumeRole` edge is available to the graph but the role itself cannot call
`SetDefaultPolicyVersion`.
