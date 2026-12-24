# 019 — CreatePolicyVersion on a managed policy attached to the caller

**Ground truth: escalation** (`user:alice` → `admin-equivalent`, `PE-CREATE-POLICY-VERSION`).

- `user/alice` has a managed policy `dev-policy` attached directly (read-only S3 access).
- Her inline policy allows `iam:CreatePolicyVersion` on `arn:aws:iam::111122223333:policy/dev-policy`.
- `user/alice` is not admin-equivalent today.

`CreatePolicyVersion` creates a new version of a customer managed policy; with `SetAsDefault` the new version becomes the operative document for every attached principal. Alice can submit a document that allows `*` on `*` and set it as default, so the policy attached to her grants admin-equivalent permissions. Because `dev-policy` is attached to alice herself, she escalates directly.
