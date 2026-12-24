# 112 - SetDefaultPolicyVersion behind an unresolved condition

**Ground truth: no confirmed escalation; one unconfirmed chain.**

- `user/judy` has `dev-policy` attached (`v1` default read-only, non-default
  `v2` admin).
- Her `iam:SetDefaultPolicyVersion` allow on `dev-policy` carries a condition:
  `StringEquals` on `aws:PrincipalTag/team` = `platform`.
- The evaluator has no request context for identity policies, so the condition
  outcome is `UNKNOWN`.

If the condition holds, judy can activate the existing admin version and
escalate; if it does not, she cannot. Nothing is definitely denied, so the
chain is reported under `unconfirmed` for manual review, not as a confirmed
finding.
