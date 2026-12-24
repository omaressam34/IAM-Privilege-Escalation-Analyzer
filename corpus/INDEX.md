# Scenario corpus

Offline account snapshots with human-written ground-truth labels.

**Methodology:** the corpus is written and committed *before* the rule it tests. Labels are frozen; any change to a label after implementation starts must be recorded in [CHANGELOG.md](CHANGELOG.md).

| ID | Title | Ground truth | Provenance | Exercises |
|----|-------|--------------|------------|-----------|
| [001](001-passrole-lambda-admin/README.md) | PassRole to a privileged role via Lambda | **escalation** | original | `PE-PASSROLE-LAMBDA` (single hop) |
| [002](002-passrole-scoped-nonprivileged/README.md) | PassRole scoped to a non-privileged role | no escalation | original | `PE-PASSROLE-LAMBDA` (target role is not admin-equivalent) |
| [003](003-passrole-blocked-by-deny/README.md) | PassRole allow overridden by an explicit Deny | no escalation | original | `PE-PASSROLE-LAMBDA` (explicit deny wins) |
| [004](004-assume-role-chain/README.md) | AssumeRole chain to a privileged role | **escalation** (2 hops) | original | `PE-ASSUME-ROLE` (multi-hop) |
| [005](005-assume-role-trust-mismatch/README.md) | AssumeRole identity allow without a matching trust policy | no escalation | original | `PE-ASSUME-ROLE` (trust policy does not list the caller) |
| [006](006-assume-role-conditional-trust/README.md) | AssumeRole with a conditional trust policy | no confirmed escalation; unconfirmed chain | original | `PE-ASSUME-ROLE` (UNKNOWN condition → unconfirmed) |
| [007](007-assume-role-account-root-trust/README.md) | AssumeRole with an account-root trust principal | **escalation** | original | `PE-ASSUME-ROLE` (account root delegates to the account) |
| [008](008-assume-role-no-identity-permission/README.md) | AssumeRole trust allow without an identity permission | no escalation | original | `PE-ASSUME-ROLE` (identity side is required) |
| [009](009-assume-role-public-trust/README.md) | AssumeRole with a public trust policy | **escalation** | original | `PE-ASSUME-ROLE` (`Principal: "*"`) |
| [010](010-trust-public/README.md) | Trust policy with `Principal: "*"` and no condition | trust exposure: **public** | original | trust exposure (unrestricted wildcard principal) |
| [011](011-trust-org-guarded/README.md) | Wildcard trust guarded by `aws:PrincipalOrgID` | trust exposure: **guarded** | original | trust exposure (organization-restricted wildcard) |
| [012](012-trust-cross-account-root/README.md) | Trust to another account's root | trust exposure: **cross_account_specific**, advisory `cross_account_without_external_id` | original | trust exposure (foreign account root, no ExternalId) |
| [013](013-trust-cross-account-external-id/README.md) | Cross-account trust with `sts:ExternalId` | trust exposure: **cross_account_specific**, restriction `sts:ExternalId` | original | trust exposure (ExternalId present) |
| [014](014-trust-wildcard-principal-arn/README.md) | Wildcard `StringLike` condition on `aws:PrincipalArn` | trust exposure: **cross_account_wildcard**, advisories `cross_account_without_external_id`, `wildcard_principal_arn_condition` | original | trust exposure (wildcard principal ARN condition) |
| [015](015-trust-cross-account-specific-principal/README.md) | Trust to a specific role in another account | trust exposure: **cross_account_specific**, advisory `cross_account_without_external_id` | original | trust exposure (specific foreign ARN) |
| [016](016-trust-service-without-source/README.md) | Service principal trust without source restrictions | trust exposure: **none** (IAM), service `events.amazonaws.com`, advisory `service_trust_without_source_conditions` | original | trust exposure (service trust, confused-deputy guidance) |
| [017](017-trust-service-with-source-account/README.md) | Service principal trust with `aws:SourceAccount` | trust exposure: **none** (IAM), service `events.amazonaws.com`, restriction `aws:SourceAccount` | original | trust exposure (service trust with source condition) |
| [018](018-trust-same-account-root/README.md) | Trust to the role's own account root | trust exposure: **same_account** | original | trust exposure (same-account root) |

## Scenario file format

Each scenario directory contains:

- `scenario.json` — offline account snapshot (`iam-pe.snapshot/v1`). Policy documents are raw AWS policy JSON.
- `expected.json` — ground truth:
  - `escalation` (bool) — is there at least one *confirmed* escalation path?
  - `confirmed_paths` — list of `{source, target, rule}` expected in the report (empty when `escalation` is `false`). Optional `path` lists the node IDs in order (used for multi-hop paths).
  - `unconfirmed` (bool) — whether any path should be reported as unconfirmed.
  - `trust` (optional) — list of expected trust-exposure results, one per role: `{role, exposure, restrictions, advisories, services}`. Compared exactly (list order matters) by `tests/test_trust_corpus.py`. Exposure classes: `public`, `cross_account_wildcard`, `cross_account_specific`, `guarded`, `unknown`, `same_account`, `none`.
  - `provenance` — `original` or a citation (e.g. a write-up URL) for scenarios derived from external sources.
  - `notes` — why this label is correct.

## Snapshot format (`iam-pe.snapshot/v1`)

```json
{
  "schema": "iam-pe.snapshot/v1",
  "name": "scenario name",
  "account_id": "111122223333",
  "region": "us-east-1",
  "users": {
    "<user-name>": {
      "inline_policies": {"<policy-name>": { }},
      "managed_policies": ["<name in managed_policies>"],
      "groups": ["<name in groups>"],
      "boundary": { }
    }
  },
  "groups": {
    "<group-name>": {"inline_policies": {"<policy-name>": { }}, "managed_policies": []}
  },
  "roles": {
    "<role-name>": {
      "trust_policy": { },
      "inline_policies": {"<policy-name>": { }},
      "managed_policies": [],
      "boundary": { }
    }
  },
  "managed_policies": {"<name>": { }}
}
```

All account IDs and ARNs in this corpus are fictional.
