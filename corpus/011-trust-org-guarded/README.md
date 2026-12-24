# 011 — Wildcard trust guarded by `aws:PrincipalOrgID`

**Trust exposure: `guarded`** (`role:org-admin`, restriction `aws:PrincipalOrgID=o-example123`).

- `role/org-admin` is admin-equivalent.
- Its trust policy allows `sts:AssumeRole` to `"Principal": "*"`, but only when `aws:PrincipalOrgID` equals `o-example123`.

The wildcard nominal principal is narrowed by an organization condition: principals outside the organization cannot assume the role. The role is still reachable from other accounts inside the organization, so it is listed as external, but it is classified as `guarded` (not `public`). No cross-account ExternalId advisory applies to the `guarded` class.
