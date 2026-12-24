# 015 — Trust to a specific role in another account

**Trust exposure: `cross_account_specific`** (`role:app-admin`, advisory `cross_account_without_external_id`).

- `role/app-admin` is admin-equivalent.
- Its trust policy allows `sts:AssumeRole` to the exact ARN `arn:aws:iam::999988887777:role/deployer`.
- There is no condition.

A single named principal in a foreign account is trusted. That is narrower than an account-root trust, but it is still cross-account without an `sts:ExternalId` condition, so the class is `cross_account_specific` with the missing-ExternalId advisory.
