# 028 — AttachUserPolicy on the caller's own user

**Ground truth: escalation** (`user:alice` → `admin-equivalent`, `PE-ATTACH-POLICY`).

- `user/alice` has no policies that make her admin-equivalent.
- Her inline policy allows `iam:AttachUserPolicy` on `arn:aws:iam::111122223333:user/alice` (her own user ARN).

Alice can attach the AWS managed policy `arn:aws:iam::aws:policy/AdministratorAccess` (which allows `*` on `*`) to her own user. Because the policy is attached to alice herself, she becomes admin-equivalent directly.
