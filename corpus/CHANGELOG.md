# Corpus changelog

Changes to scenario files or ground-truth labels, with the reason.

| Date | Change | Reason |
|------|--------|--------|
| 2026-12-24 | Initial corpus: scenarios 001–003 committed before any rule implementation. | Define ground truth before building the first rule. |
| 2026-12-24 | Added scenarios 004–009 (AssumeRole chains, trust / identity preconditions, account-root and public trust, conditional trust) before implementing the `PE-ASSUME-ROLE` rule. | Corpus-first: define ground truth for multi-hop AssumeRole paths before writing code. |
| 2026-12-24 | Added scenarios 010–018 (trust exposure: public, org-guarded, cross-account root, ExternalId, wildcard `aws:PrincipalArn`, specific foreign ARN, service trust with/without source condition, same-account root) before implementing the `trust` command. | Corpus-first: define ground truth for trust / external-exposure classification before writing code. |
| 2026-12-24 | Added scenarios 019–027 (CreatePolicyVersion: direct self-escalation, group attachment, other user's policy, explicit deny, policy on an assumable role, role trust mismatch, permission boundary, unresolved condition, role self-escalation inherited by an assumer) before implementing the `PE-CREATE-POLICY-VERSION` rule. Introduced the `admin-equivalent` virtual terminal target in `expected.json` for self-escalation findings. | Corpus-first: define ground truth for the policy-version escalation rule before writing code. |
| 2026-12-24 | Added scenarios 028–037 (Attach*Policy: AttachUserPolicy on self, AttachGroupPolicy on an empty group the caller belongs to, AttachRolePolicy on an assumable role, AttachRolePolicy on the role's own ARN, AttachUserPolicy on another user, explicit deny, permission boundary, unresolved condition, role trust mismatch, AttachRolePolicy on an already-privileged role) before implementing the `PE-ATTACH-POLICY` rule. | Corpus-first: define ground truth for the managed-policy attachment escalation rule before writing code. |
