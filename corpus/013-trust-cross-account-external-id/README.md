# 013 — Cross-account trust with `sts:ExternalId`

**Trust exposure: `cross_account_specific`** (`role:vendor-admin`, restriction `sts:ExternalId=vendor-123`, no advisories).

- `role/vendor-admin` is admin-equivalent.
- Its trust policy allows `sts:AssumeRole` from `arn:aws:iam::999988887777:root` only when `sts:ExternalId` equals `vendor-123`.

An external ID does not narrow *which* principals may call (any principal in the trusted account that knows the ID can satisfy it), so the exposure class stays `cross_account_specific`. It is recorded as a restriction and removes the `cross_account_without_external_id` advisory.
