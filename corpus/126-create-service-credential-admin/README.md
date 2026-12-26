# 126 — CreateServiceSpecificCredential for an admin-equivalent user

**Ground truth: escalation** (`user:alice` → `user:admin-user`, `PE-CREATE-SERVICE-CREDENTIAL`).

- `user/admin-user` is admin-equivalent (`Allow * on *`).
- `user/alice` may call `iam:CreateServiceSpecificCredential` on `arn:aws:iam::111122223333:user/admin-user`.

The caller can create a service-specific credential for the admin-equivalent target and receives the generated password at creation time, so the rule reports credential takeover of `admin-user` following the same model as `PE-CREATE-ACCESS-KEY`.

Scope note: real service-specific credentials are limited to the requested AWS service (for example CodeCommit Git credentials); the rule reports takeover of an admin-equivalent target and documents that service-scope limitation.
