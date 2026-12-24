# 014 — Wildcard `StringLike` condition on `aws:PrincipalArn`

**Trust exposure: `cross_account_wildcard`** (`role:wildcard-admin`, restriction `aws:PrincipalArn=arn:aws:iam::999988887777:role/ci-*`, advisories `cross_account_without_external_id`, `wildcard_principal_arn_condition`).

- `role/wildcard-admin` is admin-equivalent.
- Its trust policy allows `sts:AssumeRole` from `arn:aws:iam::999988887777:root` when `StringLike` matches `aws:PrincipalArn` against `arn:aws:iam::999988887777:role/ci-*`.
- There is no `sts:ExternalId` condition.

The condition does not name a single principal: any role in account `999988887777` whose name starts with `ci-` matches. The exposure is therefore `cross_account_wildcard` (a wildcard pattern scoped to a foreign account), flagged with `wildcard_principal_arn_condition` as well as the missing-ExternalId advisory.
