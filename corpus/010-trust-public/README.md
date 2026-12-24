# 010 — Public trust policy (`Principal: "*"`)

**Trust exposure: `public`** (`role:public-admin`, no restrictions, no advisories).

- `role/public-admin` is admin-equivalent.
- Its trust policy allows `sts:AssumeRole` to `"Principal": "*"` with no `Condition`.

Any AWS principal in any account can assume the role. A wildcard principal with no restricting condition is reported as `public`. No `missing_external_id`-style advisory applies: the role is already beyond any account boundary, and an `sts:ExternalId` condition on a wildcard principal would not make it non-public.

There is no escalation path inside this snapshot: no user or role holds an identity permission to call `sts:AssumeRole`, and a trust policy alone grants nothing.
