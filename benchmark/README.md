# Benchmark harness

This directory compares `iam-pe` with existing IAM analysis tools on the frozen
corpus in `corpus/`. The goal is to describe **differences in the question each
tool answers**, not to declare a winner. Measured results and per-scenario
analysis are in [results.md](results.md); the machine-readable matrix is
[results.csv](results.csv).

Run recorded on 2026-12-26 with:

- Python 3.11.9 (CPython, Windows)
- Cloudsplaining 0.9.1 (`cloudsplaining.exe scan`)
- Principal Mapper (`principalmapper`) 1.1.5
- 148 corpus scenarios: 60 confirmed, 14 unconfirmed-only, 65 none, and 9
  trust-exposure scenarios (`not_applicable` in the escalation matrix)

## Tools in scope

| Tool | Role in this benchmark |
|------|------------------------|
| Cloudsplaining | Policy-document scanning of the same IAM authorization details |
| PMapper (`principalmapper`) | Graph-based escalation analysis on offline IAM data |
| AWS IAM Access Analyzer | Trust/external-access comparison **table only**; live-account service, not run against these offline snapshots |

IAM Access Analyzer is intentionally absent from the per-scenario matrix: it
analyzes live account state and cannot consume an offline snapshot. No live
AWS account, credentials, API calls, or scenario deployments were used.

## Environment setup

Both tools live in isolated virtual environments outside the package's runtime
dependencies. They are not imported by `iam-pe`. `benchmark/venvs/` is ignored
by git.

```powershell
python -m venv benchmark/venvs/cloudsplaining
benchmark/venvs/cloudsplaining/Scripts/pip install cloudsplaining==0.9.1

python -m venv benchmark/venvs/pmapper
benchmark/venvs/pmapper/Scripts/pip install principalmapper==1.1.5
```

Notes:

- The PMapper distribution is **`principalmapper`** (version 1.1.5); the PyPI
  package named `pmapper` is an unrelated chemistry package.
- `principalmapper` 1.1.5 predates Python 3.10 and imports ABCs from
  `collections`. `adapters/pmapper_probe.py` installs the `collections.abc`
  aliases in-process before importing it, so the probe runs under Python 3.11
  without patching the installed package.
- The PMapper CLI's `pmapper graph create` requires live AWS API access (or a
  LocalStack endpoint), so it cannot be pointed at a synthetic snapshot. The
  probe calls PMapper's own library functions on offline authorization details
  instead: `gathering.get_nodes_groups_and_policies`,
  `gathering.update_admin_status`, the `iam_edges`, `sts_edges`, `lambda_edges`
  and `ec2_edges` local generators, and `querying.presets.privesc.can_privesc`.
  It feeds a minimal in-memory IAM client (no network).
- Lambda functions from the snapshot's optional `functions` map are passed to
  PMapper's offline Lambda edge checker shaped like `lambda:ListFunctions`
  results. The snapshot's optional `triggers` list on a function is not part of
  the IAM authorization-details or `ListFunctions` shapes passed to either
  tool. Other PMapper service checkers (S3/KMS/SNS/SQS/Secrets Manager,
  CloudFormation, Glue, ECS, SageMaker, Data Pipeline, etc.) need live resource
  lists that `iam-pe.snapshot/v1` does not model and are not run.
- EC2 instance profiles from the snapshot's optional `instance_profiles` map
  are emitted in each role's `InstanceProfileList`, so PMapper sees the same
  instance-profile associations it would receive from AWS (scenarios 144–146
  and the explicit profile in 102).

## Running

```powershell
$env:CLOUDSPLAINING_BIN = "benchmark/venvs/cloudsplaining/Scripts/cloudsplaining.exe"
$env:PMAPPER_PYTHON = "benchmark/venvs/pmapper/Scripts/python.exe"
python benchmark/run.py --jobs 4
```

Equivalent explicit flags:

```powershell
python benchmark/run.py `
  --cloudsplaining benchmark/venvs/cloudsplaining/Scripts/cloudsplaining.exe `
  --pmapper-python benchmark/venvs/pmapper/Scripts/python.exe `
  --jobs 4
```

Useful options:

- `--only 089,099,010` runs selected scenario prefixes (raw/output files are
  not written when `--no-raw` is also passed).
- `--no-raw` runs the tools and prints verdicts without rewriting
  `benchmark/raw/`, `benchmark/results.csv`, or `results.json`.
- `benchmark/convert.py <scenario.json> <out.json>` shows the converted AWS
  IAM account authorization details document on its own.

The script prints progress and writes:

- `benchmark/results.csv`: one row per scenario with the ground-truth category
  and normalized verdicts;
- `benchmark/raw/versions.json`, `benchmark/raw/results.json`;
- `benchmark/raw/cloudsplaining/<scenario>/default/` and
  `flag_all_risky_actions/`;
- `benchmark/raw/pmapper/<scenario>/`.

## Input conversion (`convert.py`)

Both offline tools consume the JSON shape returned by
`aws iam get-account-authorization-details`. `convert_snapshot()` translates an
`iam-pe.snapshot/v1` document into that shape:

- users, groups and roles keep inline and customer-managed policy attachments;
  users keep group memberships; roles keep trust documents;
- managed-policy version history is preserved in `PolicyVersionList` with
  `IsDefaultVersion` and `DefaultVersionId` matching the snapshot's
  `default_version` (or `v1` for the single-document shorthand; scenarios
  105–114 use version wrappers for `PE-SET-DEFAULT-POLICY-VERSION`);
- the snapshot's per-user `login_profile` flag (scenarios 115–125) has no
  field in the IAM authorization-details shape, so it is not passed to either
  tool; both tools see the IAM policies only;
- a role with no `trust_policy` in the snapshot (for example scenario 130)
  is emitted with an empty-statement `AssumeRolePolicyDocument`, because AWS
  authorization details always carry a document and PMapper rejects a null one;
- `instance_profiles` entries (scenarios 144–146 and 102) are emitted as each
  role's `InstanceProfileList`;
- account-generated IDs (`AIDA…`, `AGPA…`, `AROA…`, `ANPA…`, `AIPA…`) and
  dates are deterministic placeholders derived from the ARN;
- inline permission boundaries (`boundary` on a user or role) are represented
  as synthetic customer-managed policies named
  `iam-pe-boundary-<kind>-<name>` and referenced through `PermissionsBoundary`.
  Cloudsplaining also scans these synthetic policy documents as standalone
  policies; PMapper receives the same `PermissionsBoundary` references it would
  receive from AWS;
- `lambda_function_list()` separately emits `FunctionName`, `FunctionArn`,
  `Role` entries for PMapper (function `triggers` are not included).

## Verdict definitions

| Column | Tool invocation | `flagged` means |
|--------|-----------------|-----------------|
| `ground_truth` | Frozen `corpus/<scenario>/expected.json` labels | `confirmed` (`escalation: true`), `unconfirmed-only` (`unconfirmed: true` and not `escalation`), `none`, or `trust-exposure` (trust scenarios) |
| `cloudsplaining` | `cloudsplaining scan --input-file account.json --skip-open-report --output <dir>` | Any policy object in `iam-findings-account.json` has a non-empty `PrivilegeEscalation.findings` list |
| `cloudsplaining_flag_all_risky_actions` | Same command plus `--flag-all-risky-actions` | Same extraction with that flag (recorded separately as a sensitivity run) |
| `pmapper` | `python benchmark/adapters/pmapper_probe.py account.json functions.json` in the PMapper venv | Any node has `can_privesc: true`, **or** any node has `is_admin: true` while not being admin-equivalent under `iam-pe`'s evaluator (`is_privileged`, which respects permission boundaries, denies and conditions with three-valued logic) |

Trust-exposure scenarios (`expected.json` contains `trust` and no escalation
claim) are `not_applicable` for every tool. Trust analysis is compared
qualitatively with IAM Access Analyzer in [results.md](results.md).

Only normalized verdicts go into `results.csv`. Per-scenario details (flagged
policy names, finding types, PMapper paths, admin-status differences, reasons)
are in `raw/results.json`.

## Raw output layout and size

```
benchmark/raw/
  versions.json
  results.json
  cloudsplaining/<scenario>/default/
    command.txt
    stdout.txt
    stderr.txt
    privilege_escalation.json
  cloudsplaining/<scenario>/flag_all_risky_actions/
    ...same files...
  pmapper/<scenario>/
    command.txt
    probe.json
    stderr.txt
```

`raw/cloudsplaining/.../privilege_escalation.json` contains the raw
`PolicyName`, `PolicyId`, `AttachedTo` and `PrivilegeEscalation` blocks copied
verbatim from Cloudsplaining's `iam-findings-account.json` for policies with at
least one finding (`[]` when unflagged). The complete findings JSON and HTML
reports generated by Cloudsplaining are several megabytes per run because they
also contain large unrelated action-category lists; they are left in the
temporary work directory and can be regenerated with `run.py` or the recorded
`command.txt`. `probe.json` is PMapper's complete probe output (small). Command
files contain the temporary work paths from the recorded run; the inputs are
deterministic conversions of the committed scenarios.

## Read the results with these limits in mind

- The benchmark compares **scenario-level verdicts**: does a tool report any
  escalation signal for this snapshot? Cloudsplaining produces policy-level
  findings for every principal, including already-admin principals, and has no
  principal-reachability composition. PMapper is graph-based but has its own
  preconditions and modeling choices. `iam-pe` itself answers "which
  non-admin-equivalent principals can reach admin-equivalent permissions along
  an evidence-backed chain", so agreement is not expected everywhere.
- The PMapper probe normalizes PMapper's `is_admin` and `can_privesc` outputs;
  when PMapper marks a non-admin-equivalent node as `is_admin`, that is folded
  into a `flagged` verdict rather than reported as a self-escalation edge.
  `raw/results.json` keeps both pieces of evidence separately.
- Condition scenarios where `expected.json` says `unconfirmed` (not confirmed
  escalation) are reported separately from `confirmed` and `none`; neither tool
  has a three-valued `UNKNOWN` output like `iam-pe`.
- The corpus is authored to probe known escalation techniques and their
  preconditions, not sampled from real accounts; counts show how the tools
  behave on these specific questions and should not be read as population
  accuracy estimates.
