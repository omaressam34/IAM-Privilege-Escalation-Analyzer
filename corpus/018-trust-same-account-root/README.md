# 018 — Trust to the role's own account root

**Trust exposure: `same_account`** (`role:internal-admin`, no restrictions, no advisories).

- `role/internal-admin` is admin-equivalent.
- Its trust policy allows `sts:AssumeRole` to `arn:aws:iam::111122223333:root` — the same account as the role.

The root principal of the role's own account allows the account's administrators to delegate assumption to principals in the same account; nobody outside the account is trusted. This is not external exposure, so the class is `same_account`.
