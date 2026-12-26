# IAM Privilege Escalation Analyzer (`iam-pe`)

[![CI](https://github.com/omaressam34/IAM-Privilege-Escalation-Analyzer/actions/workflows/ci.yml/badge.svg)](https://github.com/omaressam34/IAM-Privilege-Escalation-Analyzer/actions/workflows/ci.yml)
![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-blue)
![Runtime](https://img.shields.io/badge/runtime-stdlib%20only-lightgrey)
![Mode](https://img.shields.io/badge/mode-offline%20%7C%20read--only-brightgreen)

**Offline, read-only AWS IAM privilege-escalation analysis with evidence for every step.**

`iam-pe` reads IAM users, groups, roles, policies, and trust policies from a JSON
snapshot — or imports an offline `aws iam get-account-authorization-details`
export — and reports how a low-privileged identity could reach
admin-equivalent permissions. It runs entirely locally: no AWS credentials, no
API calls, no exploitation.

## Why `iam-pe`

- **Evidence-backed findings.** Every step cites the policy statement, trust
  statement, or modeled post-state that supports it, with explicit `Deny`
  statements and documented API preconditions checked before confirmation.
- **Conservative three-valued logic.** `ALLOW` / `DENY` / `UNKNOWN`; only
  confirmed paths become findings, while unresolved conditional chains stay
  under `unconfirmed`.
- **20 escalation rules.** Covers `iam:PassRole` chains, credential takeover,
  policy and trust modification, group membership, and permissions boundaries.
- **More than path finding.** Includes condition-context evaluation, per-role
  trust-exposure analysis, deterministic snapshot/export sanitization, an
  offline AWS export importer with paginated-export support, stable-ID
  snapshot diffing, chokepoint analysis, text/JSON/Markdown/Mermaid output,
  and CI-friendly exit codes.
- **Validated and transparent.** A frozen 148-scenario corpus and 599 tests
  back the implementation; an offline benchmark against Cloudsplaining and
  PMapper is published scenario by scenario.

## Quick start

Requires Python 3.11+ (runtime uses the standard library only).

```bash
python -m pip install -e .
python -m iam_pe analyze corpus/001-passrole-lambda-admin/scenario.json
iam-pe analyze corpus/001-passrole-lambda-admin/scenario.json   # installed console script
```

`iam-pe` is packaged as version `0.2.0` under the MIT license; `iam-pe --help`
shows the installed console entry point (equivalent to `python -m iam_pe`). The
tag-triggered release workflow only builds and checks distributions; publishing
to PyPI is disabled and has not been performed.

Run the test suite:

```bash
python -m pip install -e ".[dev]"
python -m pytest
```

## Usage

### Analyze a snapshot

```bash
python -m iam_pe analyze snapshot.json
python -m iam_pe analyze snapshot.json --format json      # machine-readable report
python -m iam_pe analyze snapshot.json --format markdown  # report for docs/PRs
python -m iam_pe analyze snapshot.json --format mermaid   # flowchart for docs
python -m iam_pe analyze snapshot.json --fail-on-finding  # exit 2 on confirmed findings
python -m iam_pe analyze snapshot.json --chokepoints      # ranked enabler cut set
python -m iam_pe analyze snapshot.json --chokepoints --include-unconfirmed
python -m iam_pe diff before.json after.json --format markdown  # compare findings
python -m iam_pe diff before.json after.json --fail-on-new      # exit 2 on new confirmed path
```

Every finding step also has an additive machine-readable `enablers` list
(policy statement, trust statement, or permission-boundary allow, with exact
policy/Sid/index and trust element where applicable). `--chokepoints` adds a
ranked `chokepoints` section with a deterministic hitting set over those
enablers: exact minimum for up to 20 candidate enablers, deterministic greedy
approximation above that. Entries report `"closes N of M paths"`, stable path
IDs, the exact enabler, and an alternative mitigation when one applies. They
are candidates to review, not automatic removal recommendations: removing an
enabler may break legitimate use. Confirmed paths are used by default;
`--include-unconfirmed` extends the analysis to unconfirmed paths. See
[docs/guide.md](docs/guide.md#chokepoint-analysis---chokepoints) for details and
limitations.

Every finding and unconfirmed item has a deterministic `stable_id` derived from
its rule, source, target, and ordered action/resource steps (decisions and
evidence are excluded, so an unconfirmed path that becomes confirmed keeps the
same ID). `diff` accepts snapshots or AWS exports, reports NEW, RESOLVED, and
CHANGED status transitions plus an unchanged count, and supports the same
`--context` / `--context-file` options as `analyze`. Compare inputs with the
same installed `iam-pe` version.

Every `analyze` report in text, JSON, and Markdown includes a top-level
`notices` list: SCPs, session policies, and resource-based policies beyond
trust-policy handling are not evaluated, permission boundaries are only
partially evaluated, and confirmed paths may still be blocked by unseen
controls.

Resolve condition keys with a repeatable `--context KEY=VALUE` or a JSON
`--context-file` (`--context` overrides the file). Missing keys stay `UNKNOWN`
for conditions that require them, so conditional chains remain `unconfirmed`
unless the supplied context resolves them.

```bash
python -m iam_pe analyze snapshot.json --context aws:MultiFactorAuthPresent=true
python -m iam_pe analyze snapshot.json --context-file context.json
```

### Trust exposure

```bash
python -m iam_pe trust snapshot.json
python -m iam_pe trust snapshot.json --format json
python -m iam_pe trust snapshot.json --fail-on-external
```

### Import an offline AWS export

```bash
python -m iam_pe import account-export.json -o snapshot.json
```

`convert` is an alias for `import`. The command never calls AWS; warnings for
data missing from the export are printed to stderr. The input may be a single
`get-account-authorization-details` object or a JSON list of paginated response
objects; incomplete exports (`IsTruncated: true`) are rejected with a clear
error. Missing optional lists and empty lists are accepted.

### Sanitize before sharing

```bash
python -m iam_pe sanitize snapshot-or-export.json -o sanitized.json \
  --map-file local-sanitize-map.json
```

Pseudonymizes account IDs, user/role/group/policy names, and ARNs
deterministically while preserving structure, IAM paths, and wildcard matching.
The same input name maps to the same pseudonym everywhere, including policy and
trust documents. The optional map file contains the original identifiers: keep
it local and never commit it.

### Inspect rules

```bash
python -m iam_pe list-rules
```

## Example output

`corpus/001-passrole-lambda-admin/scenario.json`:

```
Scenario: 001-passrole-lambda-admin
Findings: 1 confirmed, 0 unconfirmed

Notices:
  - Service control policies (SCPs) are not evaluated; organization-level policies may block or alter the modeled permissions.
  - Session policies are not evaluated; permissions of assumed-role sessions may be narrower than the modeled principal policies.
  - Resource-based policies are not evaluated except the existing trust-policy handling for sts:AssumeRole; resource policies may allow or block access outside this model.
  - Permission boundaries are only partially evaluated: the evaluator models boundary allow/deny filtering for modeled identity-policy requests, but not every AWS boundary interaction with other controls.
  - Confirmed paths may still be blocked by unseen controls that iam-pe does not evaluate, including SCPs, session policies, non-trust resource-based policies, and incomplete permission-boundary interactions.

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

## Coverage

- **PassRole chains:** `PE-PASSROLE-LAMBDA`, `PE-PASSROLE-EC2` (strict
  instance-profile checks), `PE-PASSROLE-CLOUDFORMATION`, `PE-PASSROLE-GLUE`,
  `PE-PASSROLE-ECS`, `PE-PASSROLE-SAGEMAKER`, `PE-PASSROLE-DATA-PIPELINE`.
- **Credential takeover:** `PE-UPDATE-FUNCTION-CODE` (Lambda trigger aware),
  `PE-CREATE-ACCESS-KEY`, `PE-CREATE-SERVICE-CREDENTIAL`,
  `PE-CREATE-LOGIN-PROFILE`, `PE-UPDATE-LOGIN-PROFILE`.
- **Assumption, policy, and trust changes:** `PE-ASSUME-ROLE` (multi-hop),
  `PE-CREATE-POLICY-VERSION`, `PE-SET-DEFAULT-POLICY-VERSION`,
  `PE-ATTACH-POLICY`, `PE-PUT-POLICY`, `PE-ADD-USER-TO-GROUP`,
  `PE-UPDATE-TRUST-POLICY`, `PE-MODIFY-PERMISSIONS-BOUNDARY`.
- **Condition engine:** string, ARN, `Bool`, `Null`, numeric, date, and IP
  operators; `ForAnyValue:` / `ForAllValues:`; `...IfExists`; multi-valued
  context keys.
- **Additional commands:** `trust` external-exposure classification,
  `import` / `convert` for offline AWS authorization-details exports,
  deterministic `sanitize`, stable-ID `diff`, and `--chokepoints` analysis.

## Benchmark

Measured offline on 2026-12-26 against the frozen 148-scenario corpus (60
confirmed, 65 none, 14 unconfirmed-only, 9 trust-exposure) using Cloudsplaining
0.9.1 and PMapper 1.1.5. Scenario-level results, methodology, and per-scenario
analysis are in [benchmark/results.md](benchmark/results.md).

IAM Access Analyzer is compared in the trust/external-access table only and was
not run; no claim is made about its findings on the corpus.

## Documentation

- [Complete guide](docs/guide.md) — detailed usage, rule semantics, importer, trust analysis, full corpus, benchmark, limitations, and project layout.
- [Design and evaluation semantics](docs/design.md)
- [Validation protocol and measured performance](docs/validation.md)
- [Benchmark results](benchmark/results.md) and [benchmark methodology](benchmark/README.md)
- [Corpus index](corpus/INDEX.md) and [frozen-label changelog](corpus/CHANGELOG.md)
- [Package changelog](CHANGELOG.md)
- [Trust / external exposure reference](docs/design.md#trust--external-exposure-analysis-trust-command)

## Scope and limitations

- Static single-account snapshot analysis; no AWS credentials, API calls, or exploitation.
- SCPs, session policies, and resource-based policies beyond trust policies are not modeled. Cross-account trust exposure is reported by `trust`, not as an `analyze` edge.
- Sanitization is pseudonymization, not anonymization: it preserves structure and name lengths for semantic fidelity, and the optional mapping file can restore originals. Never commit the mapping file.
- The condition engine supports the documented operator set; unsupported or unresolvable conditions remain `UNKNOWN`. `trust` classifies conditions structurally and does not use the CLI context.
- Some rules model only admin-equivalent targets, wildcard resource probes, or synthetic post-states. See the [complete guide](docs/guide.md#limitations-of-the-current-slice) for per-rule limitations.
- Chokepoint entries are ranked candidates to review, not automatic removal advice: the hitting-set model is statement-level and approximate (exact at 20 or fewer candidates, deterministic greedy above 20), and removing an enabler may break legitimate use.

## Responsible use

Use `iam-pe` only with snapshots from accounts you own or are authorized to
assess. Findings should be reviewed by an authorized owner before remediation.
