# 012 — Trust to another account's root (`arn:aws:iam::999988887777:root`)

**Trust exposure: `cross_account_specific`** (`role:partner-admin`, advisory `cross_account_without_external_id`).

- `role/partner-admin` is admin-equivalent.
- Its trust policy allows `sts:AssumeRole` from the root of foreign account `999988887777` (account-level delegation: that account's administrator decides which of its principals may assume the role).
- There is no `sts:ExternalId` condition.

The role is exposed to one specific foreign account, so it is `cross_account_specific`. Because the cross-account trust has no `sts:ExternalId` condition, the `cross_account_without_external_id` advisory is attached (AWS recommends an external ID to prevent confused-deputy problems in third-party trust).
