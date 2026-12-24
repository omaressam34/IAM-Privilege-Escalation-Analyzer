# 125 - Target user capped by a permission boundary is not admin-equivalent

**Ground truth: no escalation.**

- `user/alice` may call `iam:UpdateLoginProfile` on `user/admin-user`.
- `user/admin-user` has an inline `Allow * on *` policy and a login profile
  (`login_profile: true`), but a permission boundary that allows only
  `s3:GetObject`.

`admin-user`'s effective permissions are filtered by the boundary, so it is
not admin-equivalent under the evaluator's `*` on `*` probe. Taking over its
console password does not give alice admin-equivalent permissions.
