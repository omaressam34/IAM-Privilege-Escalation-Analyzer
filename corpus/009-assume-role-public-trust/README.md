# 009 — AssumeRole with a public trust policy

**Ground truth: escalation** (`user:heidi` → `role:lambda-admin`, `PE-ASSUME-ROLE`).

- `role/lambda-admin`'s trust policy is `"Principal": "*"` for `sts:AssumeRole` — it trusts every principal.
- `user:heidi` may call `sts:AssumeRole` on `role/lambda-admin`.
- `role/lambda-admin` is admin-equivalent.

The trust wildcard matches heidi, and her identity policy allows the call, so the edge exists. The same public trust policy is also an external-exposure problem — any principal in any account could assume the role — which belongs to the trust/exposure analysis (planned separate slice).
