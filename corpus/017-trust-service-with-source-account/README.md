# 017 — Service principal trust with `aws:SourceAccount`

**Trust exposure: `none` for IAM callers; service principal `events.amazonaws.com`; restriction `aws:SourceAccount=111122223333`.**

- `role/events-role` is admin-equivalent.
- Its trust policy allows `sts:AssumeRole` to `events.amazonaws.com` only when `aws:SourceAccount` equals the account ID.

The IAM exposure class is `none` (service-only trust). The source condition is recorded as a restriction and the `service_trust_without_source_conditions` advisory is not attached.
