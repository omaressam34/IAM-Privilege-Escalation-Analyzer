# IAM Privilege Escalation Analyzer (`iam-pe`)

Offline, read-only Python tool that reads AWS IAM policies, roles and trust
policies from a JSON snapshot and reports privilege-escalation paths to
admin-equivalent permissions, with the evidence for every step.

> **Status: vertical slice.** One rule runs end-to-end:
> `PE-PASSROLE-LAMBDA` (`iam:PassRole` + Lambda → privileged role).
> More rules, trust-policy exposure analysis, multi-hop paths and the
> benchmark are planned. See [docs/design.md](docs/design.md) for the design,
> evaluation semantics and known limitations.

## Quick start

Requires Python 3.11+.

```bash
python -m pip install -e .
python -m iam_pe analyze corpus/001-passrole-lambda-admin/scenario.json
python -m pytest
```

Other commands:

```bash
python -m iam_pe list-rules
python -m iam_pe analyze <snapshot.json> --format json      # machine-readable report
python -m iam_pe analyze <snapshot.json> --format mermaid   # flowchart for docs
python -m iam_pe analyze <snapshot.json> --fail-on-finding  # exit code 2 on confirmed findings
```

## Example

`corpus/001-passrole-lambda-admin/scenario.json`:

```
Scenario: 001-passrole-lambda-admin
Findings: 1 confirmed, 0 unconfirmed

[F-001] HIGH  PE-PASSROLE-LAMBDA
  user:alice -> role:lambda-admin
    1. iam:PassRole on arn:aws:iam::111122223333:role/lambda-admin  [ALLOW]
       what: Pass role:lambda-admin to a new Lambda function
       evidence: inline:user:alice:dev-policy (Allow, sid=PassAdminRole)
    2. lambda:CreateFunction on arn:aws:lambda:us-east-1:111122223333:function:*  [ALLOW]
       what: Create a Lambda function in the account
       evidence: inline:user:alice:dev-policy (Allow, sid=ManageFunctions)
    3. lambda:InvokeFunction on arn:aws:lambda:us-east-1:111122223333:function:*  [ALLOW]
       what: Invoke that function and run code with the passed role
       evidence: inline:user:alice:dev-policy (Allow, sid=ManageFunctions)
    4. sts:AssumeRole on arn:aws:iam::111122223333:role/lambda-admin  [ALLOW]
       what: role:lambda-admin trusts lambda.amazonaws.com
       evidence: trust:role:lambda-admin (Allow)
  remediation: Restrict iam:PassRole to the specific role ARNs the principal actually needs, avoid granting it on roles with broader permissions, and consider the iam:PassedToService condition key to limit PassRole to lambda.amazonaws.com.
```

`corpus/002-passrole-scoped-nonprivileged/scenario.json` (PassRole is scoped to a
role that is not admin-equivalent) and
`corpus/003-passrole-blocked-by-deny/scenario.json` (an explicit `Deny` blocks
the allow) both report no confirmed paths.

## How it works

1. **Load** an offline snapshot (`iam-pe.snapshot/v1`) — users, groups, roles,
   trust policies, managed/inline policies, optional permission boundaries.
2. **Evaluate** each required action with a three-valued evaluator:
   `ALLOW` / `DENY` / `UNKNOWN`. Explicit deny wins; permission boundaries
   filter; conditions that are not implemented yield `UNKNOWN`, never a silent
   allow.
3. **Rules** encode escalation primitives. `PE-PASSROLE-LAMBDA` checks, for a
   principal `P` and a role `R`: `R` is admin-equivalent, `P` may
   `iam:PassRole` on `R`, `P` may `lambda:CreateFunction` and
   `lambda:InvokeFunction`, and `R` trusts `lambda.amazonaws.com`.
4. **Graph search** (BFS) finds paths from non-privileged principals to
   privileged targets; cycles are excluded.
5. **Report** as text, JSON (`iam-pe.report/v1`) or Mermaid.

**Definition used in this slice — "admin-equivalent":** a principal whose
effective identity policies (including any permission boundary) allow `*` on
`*`. The definition is intentionally narrow and documented in
[docs/design.md](docs/design.md).

## Corpus

`corpus/` holds labeled offline scenarios. It is written and committed **before**
the rules it tests (see git history), and labels are frozen
([corpus/CHANGELOG.md](corpus/CHANGELOG.md)).

| ID | Title | Ground truth |
|----|-------|--------------|
| [001](corpus/001-passrole-lambda-admin/README.md) | PassRole to a privileged role via Lambda | escalation |
| [002](corpus/002-passrole-scoped-nonprivileged/README.md) | PassRole scoped to a non-privileged role | no escalation |
| [003](corpus/003-passrole-blocked-by-deny/README.md) | PassRole allow overridden by an explicit Deny | no escalation |

`tests/test_corpus.py` checks every scenario against its `expected.json`.

## Benchmark status

**Not run yet.** The comparison harness has not been written and no results
exist. Planned comparisons and methodology are in
[docs/design.md](docs/design.md#benchmark-methodology-planned-not-yet-run):

- Cloudsplaining and PMapper on a frozen corpus, run from scripts with recorded
  versions, commands and raw output.
- IAM Access Analyzer in the trust/external-access comparison table only: it is
  an AWS service that analyzes live account state, not an offline JSON tool,
  so it is not given a row in the offline per-scenario matrix.
- Results will be framed as differences in the question each tool answers, not
  as pass/fail, and will be added only after being measured.

## Limitations of the current slice

- Conditions are not implemented: any statement with a `Condition` produces
  `UNKNOWN`. A chain with no `DENY` but at least one `UNKNOWN` step is listed
  under `unconfirmed`, not as a confirmed finding.
- Only the `lambda.amazonaws.com` service principal is checked in trust
  policies; `NotPrincipal` yields `UNKNOWN`.
- Lambda function resource scoping uses the wildcard function ARN
  (`...:function:*`), so policies scoped to a specific function name or prefix
  are not matched. See [docs/design.md](docs/design.md#known-limitations-of-this-rule).
- No SCPs, session policies or resource-based policies beyond trust policies.
- No AWS credentials, no API calls, no exploitation.

## Project layout

```
src/iam_pe/            package (runtime: standard library only)
  loader.py            snapshot parsing and validation
  matching.py          IAM wildcard matching
  evaluator.py         policy evaluation (ALLOW / DENY / UNKNOWN, boundaries, trust)
  conditions.py        condition evaluation (three-valued, operators added on demand)
  targets.py           admin-equivalent definition
  graph.py             edge types and BFS path search
  rules/               escalation rules (one module per rule)
  report.py            text / JSON / Mermaid renderers
  analyzer.py          snapshot -> report pipeline
  cli.py               command-line interface
corpus/                labeled offline scenarios (ground truth)
docs/design.md         design, semantics, methodology, roadmap
tests/                 unit, CLI and corpus tests
```
