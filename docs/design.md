# Design

`iam-pe` is an offline, read-only analyzer for AWS IAM privilege escalation. It
takes a JSON snapshot of an account's IAM configuration (policies, roles, trust
policies) and reports confirmed escalation paths to admin-equivalent
permissions, with the evidence for every step.

This document describes what is implemented today and what is planned. Anything
not yet measured (e.g. behavior of other tools) is written as a question to
verify, not as a fact.

## Status

**Implemented so far:** two rules, `PE-PASSROLE-LAMBDA` and `PE-ASSUME-ROLE`,
run end-to-end: snapshot JSON → evaluator → rules → graph → multi-hop path
search → report (text / JSON / Mermaid).

Planned (see [Roadmap](#roadmap)): trust/external-exposure analysis, more
rules, benchmark against existing tools.

## Non-goals

- No AWS credentials, no API calls, no live exploitation. Input is JSON files.
- Not a complete IAM policy simulator. The supported subset is listed below;
  anything outside it produces `UNKNOWN`, never a silent `ALLOW`.
- No SCPs, session policies, resource-based policies for arbitrary services,
  or KMS grants in the current slice.
- No deployment of vulnerable labs (e.g. CloudGoat) in the initial scope.

## Stack

- Python 3.11+, standard library only at runtime (`json`, `re`, `argparse`,
  `dataclasses`, `functools`, `collections`).
- `pytest` for tests (dev dependency).
- Git history carries the corpus-first order: scenarios and labels are committed
  before the rule they test.

## Pipeline

```
scenario.json ──▶ loader ──▶ Account model
                                │
                                ▼
                        evaluator.evaluate(principal, action, resource)
                                │
                                ▼
                        rules (one rule = one escalation primitive)
                                │  confirmed edges / unconfirmed edges
                                ▼
                        graph.find_paths (BFS to privileged targets)
                                │
                                ▼
                        report (text | json | mermaid)
```

## Snapshot format (`iam-pe.snapshot/v1`)

See [corpus/INDEX.md](../corpus/INDEX.md) for the format and examples. Policy
documents inside the snapshot are ordinary AWS policy JSON, so the same
documents can be extracted and given to other tools.

## Evaluation semantics

`evaluator.evaluate(account, identity, action, resource)` returns a `Decision`
with one of three effects: `ALLOW`, `DENY`, `UNKNOWN`, plus `reason` and
`evidence` (policy name, statement index, Sid, detail).

Supported subset (slice):

1. **Identity policies:** inline policies, managed policies referenced by name,
   and group policies for users.
2. **Statement matching:** `Action` / `NotAction` with IAM wildcards (`*`, `?`);
   actions are case-insensitive. `Resource` / `NotResource` with IAM wildcards;
   resources are case-sensitive.
3. **Evaluation order:**
   - any matching `Deny` in an identity policy → `DENY`;
   - permission boundary (when present) is a filter: an explicit deny in the
     boundary → `DENY`; no matching allow in the boundary → `DENY`;
   - any matching `Allow` → `ALLOW`;
   - otherwise → `DENY` (implicit).
4. **Trust policies:** two checks share the same trust-statement evaluation
   (`_eval_trust`):
   - `service_can_assume(account, role, service)` matches service principals
     (`Service` entries, case-insensitive wildcards, `"Principal": "*"`).
   - `principal_can_assume(account, role, caller)` matches IAM callers (users
     and roles) against `"*"` / `{"AWS": "*"}`, the caller's 12-digit account
     ID, the account-root ARN `arn:aws:iam::<account-id>:root` (delegates to
     every principal in that account), or the caller's exact ARN. Wildcards
     inside an ARN are not matched; `Service`, `Federated` and
     `CanonicalUser` entries do not match IAM callers.

   `NotPrincipal` is not supported and yields `UNKNOWN`.

### Three-valued logic (`UNKNOWN`)

Conditions are implemented on demand as rules need them. In the current slice
no condition operators are implemented, so **any statement that carries a
`Condition` produces `UNKNOWN`** (the detail lists the unsupported condition).

- `ALLOW` requires every matching allow to be definite and no unresolved deny.
- If a request would be allowed but some matching statement (allow or deny)
  depends on an unresolved condition, the result is `UNKNOWN`.
- `UNKNOWN` steps never create confirmed findings. A chain whose steps are all
  `ALLOW` or `UNKNOWN` (and none `DENY`) is reported under `unconfirmed` for
  manual review.
- A statement whose condition evaluates to `FALSE` does not match.

Future operators (added when a scenario requires them): `StringEquals`,
`StringNotEquals`, `StringLike`, `StringNotLike`, `Bool`, `Null`, `ArnLike`,
`ArnEquals`; set operators (`ForAnyValue:`, `ForAllValues:`) and `...IfExists`
are deferred. Unsupported keys/operators remain `UNKNOWN`.

## Definitions

**Admin-equivalent (slice definition):** a principal whose effective identity
policies (including any permission boundary) allow the wildcard action `*` on
the wildcard resource `*`. The probe runs through the same evaluator, so an
explicit deny or a boundary blocks it. A broader probe list (e.g.
`iam:AttachUserPolicy`, `iam:CreatePolicyVersion`, ...) is future work; the
definition is intentionally narrow and documented here so labels stay honest.

## Rule: `PE-PASSROLE-LAMBDA`

"PassRole to a privileged role via Lambda."

For every principal `P` and every role `R` (`P != R`), the rule checks:

| # | Precondition | Checked with |
|---|--------------|--------------|
| 0 | `R` is admin-equivalent | `targets.is_privileged(R)` |
| 1 | `P` may pass `R` | `evaluate(P, "iam:PassRole", R.arn)` |
| 2 | `P` may create functions | `evaluate(P, "lambda:CreateFunction", "arn:aws:lambda:<region>:<account>:function:*")` |
| 3 | `P` may invoke functions | `evaluate(P, "lambda:InvokeFunction", <same function ARN>)` |
| 4 | `R` trusts `lambda.amazonaws.com` | `service_can_assume(R, "lambda.amazonaws.com")` |

- All four steps `ALLOW` → confirmed edge `P → R` with every step's evidence.
- Any step `DENY` → no edge and no unconfirmed entry.
- No `DENY` but at least one `UNKNOWN` → unconfirmed edge (reported separately).

Remediation text for findings: scope `iam:PassRole` to specific role ARNs the
principal actually needs, do not grant it on roles with broader permissions, and
consider the `iam:PassedToService` condition key.

### Known limitations of this rule

- Lambda function resource scoping: the probe uses the wildcard function ARN
  `...:function:*`. Policies scoped to a specific function name or prefix (e.g.
  `...:function:my-app-*`) do not match the probe even though a matching
  function could be created and invoked. Intersecting resource patterns to pick
  a witness ARN is future work.
- `lambda:CreateFunction` / `lambda:InvokeFunction` are assumed to be granted
  for actions on the wildcard function ARN; resource-level nuances of Lambda
  authorization are not modeled beyond IAM wildcard matching.
- Only the `lambda.amazonaws.com` service principal is considered.

## Rule: `PE-ASSUME-ROLE`

"Assume a role that trusts the caller."

For every principal `P` (user or role) and every role `R` (`P != R`):

| # | Precondition | Checked with |
|---|--------------|--------------|
| 1 | `P`'s identity policies allow `sts:AssumeRole` on `R.arn` | `evaluate(P, "sts:AssumeRole", R.arn)` |
| 2 | `R`'s trust policy allows `P` to assume it | `principal_can_assume(account, R, P)` |

- Both `ALLOW` → confirmed edge `P → R` with the evidence from each side.
- Any `DENY` → no edge and no unconfirmed entry.
- No `DENY` but at least one `UNKNOWN` (e.g. a condition on the trust
  statement) → unconfirmed edge.

Edges are emitted for **every role `R`**, not only privileged ones, so that
multi-hop chains (`P → R1 → R2 → ... → privileged`) are discovered by the graph
search. A non-privileged role that can assume a privileged one is itself
reported as a source.

### Known limitations of this rule

- Single-account snapshots: cross-account trust exposure ("who outside the
  account can assume this role?") is not an edge in this slice; that is the
  separate trust/external-exposure analysis (planned).
- Trust conditions are not evaluated yet, so conditional trust statements
  produce `UNKNOWN` → unconfirmed chains.
- `NotPrincipal`, `Federated` and `CanonicalUser` principals are not modeled.

## Graph and path search

- Nodes: principal IDs (`user:alice`, `role:lambda-admin`).
- Edge: `src`, `dst`, `rule_id`, `severity`, `title`, `steps`, `remediation`.
  Each step carries the action, the resource, the `Decision` and a short
  description.
- `find_paths(edges, targets)` runs BFS from every non-privileged node that has
  outgoing edges. Simple paths only (cycles such as a role that can assume
  itself are excluded). Paths stop at the first privileged node.
- Limits: `--max-paths` (default 50), `--max-depth` (default 8).

Paths may be multi-hop: `find_paths` walks edges from every rule, so chains
such as `user:alice → role:deploy-role → role:lambda-admin` are reported as one
finding whose `path` lists the nodes in order and whose `steps` concatenate
each edge's steps. Every edge keeps its own `rule` in the report's `edges`
list; the top-level `rule` field is the first edge's rule (all chains in the
current corpus use a single rule).

## Report schema (`iam-pe.report/v1`)

```json
{
  "schema": "iam-pe.report/v1",
  "tool": "iam-pe",
  "tool_version": "0.1.0",
  "scenario": "001-passrole-lambda-admin",
  "findings": [
    {
      "id": "F-001",
      "rule": "PE-PASSROLE-LAMBDA",
      "severity": "high",
      "title": "...",
      "source": "user:alice",
      "target": "role:lambda-admin",
      "path": ["user:alice", "role:lambda-admin"],
      "edges": [{"src": "user:alice", "dst": "role:lambda-admin", "rule": "PE-PASSROLE-LAMBDA"}],
      "steps": [
        {
          "action": "iam:PassRole",
          "resource": "arn:aws:iam::111122223333:role/lambda-admin",
          "decision": "ALLOW",
          "reason": "allowed",
          "description": "Pass role:lambda-admin to a new Lambda function",
          "evidence": [{"policy": "inline:user:alice:dev-policy", "effect": "Allow", "sid": "PassAdminRole", "statement_index": 0, "detail": ""}]
        }
      ],
      "remediation": "..."
    }
  ],
  "unconfirmed": [
    {"id": "U-001", "rule": "...", "source": "...", "target": "...", "steps": []}
  ],
  "summary": {"findings": 1, "unconfirmed": 0}
}
```

- `text` — human-readable (default).
- `json` — machine-readable, used by tests and the future benchmark harness.
- `mermaid` — `flowchart LR` of findings (confirmed edges solid, unconfirmed
  dashed).
- `--fail-on-finding` exits with code 2 when `summary.findings > 0` (useful in
  CI). Invalid input exits with code 1.

## Trust / external exposure analysis (planned, not implemented)

A separate slice reusing the evaluator's statement/condition logic:

- Per role: `exposure ∈ {public, cross_account_wildcard, cross_account_specific,
  same_account, guarded, unknown}`.
- Checks: `Principal: "*"` / `{"AWS": "*"}` without conditions; account-root
  principals (`arn:aws:iam::<id>:root`) delegating to an entire account;
  wildcards in `StringLike` conditions on `aws:PrincipalArn`; presence or
  absence of `sts:ExternalId`; `aws:PrincipalOrgID` as a restriction;
  service principals without `aws:SourceArn` / `aws:SourceAccount`
  (confused-deputy pattern).
- The same trust policy is evaluated against hypothetical caller contexts
  (any AWS account, a specific foreign account, the public internet) instead of
  a single request context.

## Corpus methodology

- `corpus/<NNN>-<slug>/` holds `scenario.json`, `expected.json`, `README.md`.
- **Corpus first:** scenarios and labels are committed before the rule they
  test. The git history is the evidence.
- **Labels are frozen:** any change to a scenario or label after results are
  known is recorded in `corpus/CHANGELOG.md` with the reason.
- **Provenance:** `expected.json` records `provenance` — `original`, or a
  citation when a scenario is transcribed from a public technique write-up
  (e.g. Hacking The Cloud, CloudGoat write-ups).
- **Tests:** `tests/test_corpus.py` checks that the analyzer's confirmed paths
  and unconfirmed flag match `expected.json` for every scenario.

## Benchmark methodology (planned, not yet run)

Goal: compare `iam-pe` with existing tools on a frozen corpus and report
*differences in what question each tool answers*, not "tool X failed".

Tools in scope:

| Tool | Planned role |
|------|--------------|
| Cloudsplaining | Policy-level findings on the same policy documents |
| PMapper | Graph-based analysis (feasibility of offline/local input to be verified at benchmark time) |
| IAM Access Analyzer | Trust / external-access comparison **table only** |

Rules:

- Every tool result is produced by a script in `benchmark/` and recorded with
  tool version, exact command and date; raw output is stored under
  `benchmark/raw/<tool>/<scenario>/`.
- Normalized verdict per tool/scenario: `flagged`, `not_flagged`,
  `not_applicable`, `error`.
- **IAM Access Analyzer** is an AWS service that analyzes live account state.
  It is not an offline JSON tool, so it is not given a row in the per-scenario
  corpus matrix. It belongs in the trust/external-access comparison table with
  its question ("who outside the zone of trust can access this resource?"),
  input (live account) and output (findings). Running it against scenarios
  would require deploying them in a sandbox account, which is optional future
  work.
- Behavior of other tools (inputs they accept, findings they produce) is
  established by installing and running them, not from memory.
- Per-scenario results are read as: does the scenario's ground truth fall
  within the question the tool asks? If not, the cell is `not_applicable`.

## Roadmap

1. ~~Corpus first: scenarios 001–003 + labels committed.~~ Done.
2. ~~Vertical slice: `PE-PASSROLE-LAMBDA` end-to-end + tests.~~ Done.
3. ~~`PE-ASSUME-ROLE` (identity + trust preconditions) and multi-hop paths;
   scenarios 004–009 committed first.~~ Done.
4. Trust / external exposure slice (scenarios first).
5. More rules, one at a time, each preceded by committed scenarios:
   `iam:CreatePolicyVersion` / `iam:SetDefaultPolicyVersion`,
   `iam:Attach*Policy` / `iam:Put*Policy`, `iam:AddUserToGroup`,
   `iam:UpdateAssumeRolePolicy`, PassRole + EC2, `lambda:UpdateFunctionCode`,
   `iam:CreateAccessKey` / `iam:UpdateLoginProfile`.
6. Conditions on demand: implement operators as scenarios require them.
7. Benchmark harness + results.
8. README with measured results only.
