# 026 — CreatePolicyVersion behind an unresolved condition

**Ground truth: no confirmed escalation; one unconfirmed chain.**

- `user/judy` has `dev-policy` attached directly.
- Her `iam:CreatePolicyVersion` allow on `dev-policy` carries a condition:
  `StringEquals` on `aws:PrincipalTag/team` = `platform`.
- The evaluator has no request context for identity policies, so the condition's
  outcome is `UNKNOWN`.

If the condition holds, judy can create a new default admin version of `dev-policy` and escalate; if it does not, she cannot. Nothing is definitely denied, so the chain is reported under `unconfirmed` for manual review, not as a confirmed finding.
