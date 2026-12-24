# 109 - SetDefaultPolicyVersion allow overridden by an explicit Deny

**Ground truth: no escalation.**

- `user/frank` has `dev-policy` attached directly; `v1` default is read-only
  and `v2` allows `*` on `*`.
- Frank's inline policy contains both an `Allow` and an explicit `Deny` for
  `iam:SetDefaultPolicyVersion` on `dev-policy`.

An explicit `Deny` overrides the allow, so the evaluator returns `DENY` for the
switch. Frank cannot activate the admin version.
