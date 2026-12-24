# 121 - CreateLoginProfile behind an unresolved condition

**Ground truth: no confirmed escalation; one unconfirmed chain.**

- `user/alice` has an `iam:CreateLoginProfile` allow on `user/admin-user` with
  condition `StringEquals` on `aws:PrincipalTag/team` = `platform`.
- `user/admin-user` is admin-equivalent and has no login profile
  (`login_profile: false`).
- The evaluator has no request context for identity policies, so the condition
  outcome is `UNKNOWN`.

If the condition holds, alice can create the console password and act as the
admin-equivalent user; if it does not, she cannot. Nothing is definitely
denied, so the chain is reported under `unconfirmed` for manual review, not as
a confirmed finding.
