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

## Scenario file format

Each scenario directory contains:

- `scenario.json` — offline account snapshot (`iam-pe.snapshot/v1`). Policy documents are raw AWS policy JSON.
- `expected.json` — ground truth:
  - `escalation` (bool) — is there at least one *confirmed* escalation path?
  - `confirmed_paths` — list of `{source, target, rule}` expected in the report (empty when `escalation` is `false`). Optional `path` lists the node IDs in order (used for multi-hop paths).
  - `unconfirmed` (bool) — whether any path should be reported as unconfirmed.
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
