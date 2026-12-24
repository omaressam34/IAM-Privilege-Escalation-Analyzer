# 016 — Service principal trust without source restrictions

**Trust exposure: `none` for IAM callers; service principal `events.amazonaws.com`; advisory `service_trust_without_source_conditions`.**

- `role/service-role` is admin-equivalent.
- Its trust policy allows `sts:AssumeRole` to the service principal `events.amazonaws.com` with no `Condition`.

No IAM principal (user, role, account) can assume the role, so the IAM exposure class is `none`. The trusted service is recorded, and because the statement has no `aws:SourceArn`, `aws:SourceAccount` or `aws:SourceVpce` condition, the `service_trust_without_source_conditions` advisory is attached (confused-deputy hardening guidance for service trust policies).
