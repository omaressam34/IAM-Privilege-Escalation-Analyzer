# 105 - SetDefaultPolicyVersion on a managed policy attached to the caller

**Ground truth: escalation** (`user:alice` -> `admin-equivalent`, `PE-SET-DEFAULT-POLICY-VERSION`).

- `user/alice` has managed policy `dev-policy` attached directly. Its current
  default version `v1` grants only read-only S3 access.
- `dev-policy` also has a non-default version `v2` that allows `*` on `*`.
- Alice's inline policy allows `iam:SetDefaultPolicyVersion` on
  `arn:aws:iam::111122223333:policy/dev-policy`.
- Alice is not admin-equivalent today.

`iam:SetDefaultPolicyVersion` activates an existing non-default version of a
customer managed policy for every principal it is attached to. Alice can switch
`dev-policy`'s default from `v1` to `v2`, which immediately grants her
admin-equivalent permissions. Unlike `PE-CREATE-POLICY-VERSION`, this needs no
policy-write permission and no new document: the admin version already exists.
