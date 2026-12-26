# Validation and Performance Log

This document defines how to validate `iam-pe` against real AWS data and records
only measurements that were actually run. Nothing in the CloudGoat section has
been executed yet; every result row says `not yet run`.

## CloudGoat sandbox validation protocol

Use only an isolated, authorized AWS sandbox account. CloudGoat deploys real,
vulnerable IAM resources and may create access keys or other credentials; never
run it in a production or shared account.

1. **Prepare the sandbox.** Use a dedicated AWS account with a budget alarm,
   confirm the caller is authorized, and install the CloudGoat CLI plus the AWS
   CLI in an isolated working directory outside this repository. Record the
   sandbox account ID, region, date, CloudGoat version, and operator.
2. **Create one scenario.** Follow the CloudGoat documentation to deploy a
   single IAM scenario, for example:

   ```bash
   cloudgoat create <scenario-name>
   ```

   Record the scenario name and the intended escalation path from the scenario
   documentation before analyzing anything.
3. **Export IAM authorization details offline.** From the sandbox account:

   ```bash
   aws iam get-account-authorization-details --output json > auth-export.json
   ```

   If the result has `"IsTruncated": true`, retrieve the remaining pages with
   `aws iam get-account-authorization-details --marker <Marker> --output json`,
   save each page as its own JSON file, and combine them into a JSON list of
   page objects. `iam-pe` accepts that list, merges the pages, and rejects an
   incomplete export instead of silently analyzing a partial account.
4. **Sanitize before sharing or committing.** Pseudonymize account IDs, entity
   names, and ARNs while keeping the same JSON shape (snapshot or export):

   ```bash
   iam-pe sanitize auth-export.json -o sanitized-export.json \
     --map-file local-sanitize-map.json
   ```

   The map file contains the original identifiers and must stay local; never
   commit it, paste it into a report, or upload it. Sanitization preserves path
   and wildcard semantics so assertions remain meaningful; check that the
   output contains no real account IDs or names before storing it with results.
5. **Convert and analyze.**

   ```bash
   iam-pe import sanitized-export.json -o snapshot.json --name cloudgoat-<scenario>
   iam-pe analyze snapshot.json --format json > report.json
   iam-pe trust snapshot.json --format json > trust-report.json
   ```

   Import warnings are expected for data AWS does not include in authorization
   details (login profiles and Lambda functions). Keep the warnings with the
   validation record.
6. **Compare against the intended path.** For each finding, check whether the
   path, source, target, and rule match the scenario's documented escalation
   path. Record a confirmed matched path, a missed expected path (false
   negative), an extra reported path (false positive or context-dependent
   path), or an unconfirmed item. Do not count an unconfirmed item as a
   confirmed finding.
7. **Clean up.** Destroy the scenario with the CloudGoat CLI (for example
   `cloudgoat destroy <scenario-name>`), delete any credentials created during
   testing, and verify the sandbox account has no leftover IAM users, roles,
   policies, keys, or CloudGoat stacks. Remove local export/map files when they
   are no longer needed.

### CloudGoat validation results

No CloudGoat validation run has been performed yet. Fill one row per scenario
after running the protocol above; keep `not yet run` until then.

| Validation target | Run date / operator | Expected / intended path | Observed findings | Missed paths (FN) | Extra paths (FP) | Root-cause notes | Status |
|-------------------|---------------------|---------------------------|--------------------|-------------------|------------------|------------------|--------|
| CloudGoat IAM scenario 1 (record scenario name) | — | — | — | — | — | — | not yet run |
| CloudGoat IAM scenario 2 (record scenario name) | — | — | — | — | — | — | not yet run |
| CloudGoat IAM scenario 3 (record scenario name) | — | — | — | — | — | — | not yet run |
| Own authorized sandbox export (record account/date) | — | — | — | — | — | — | not yet run |

### False-positive / false-negative root-cause log

Add one row for every discrepancy found in a validation run. The table is
intentionally empty because no validation run has been performed yet.

| Run / scenario | Category | Finding or missed path | Root cause | Evidence | Follow-up / issue |
|----------------|----------|------------------------|------------|----------|-------------------|
| _(none yet)_ | | | | | |

Likely root causes to check before filing a bug (never assume one without
evidence):

- **Unseen control plane:** an SCP, session policy, resource-based policy, or
  permissions boundary outside the modeled subset blocks a path; `analyze`
  reports confirmed paths that may still be blocked by unseen controls.
- **Export gaps:** AWS authorization details omit login profiles and Lambda
  functions, so login-profile and function-code rules are advisory on imported
  snapshots; missing attachments or groups produce import warnings.
- **Condition context:** a condition requires `--context` / `--context-file`
  values that were not supplied, so a path remains under `unconfirmed` rather
  than becoming a confirmed finding.
- **Unsupported semantics:** `NotPrincipal`, `Federated` / `CanonicalUser`
  principals, wildcard principal ARNs, or unsupported condition operators are
  intentionally left `UNKNOWN` / `unknown` instead of guessed.
- **Rule scope:** some rules model wildcard resource probes or synthetic
  post-states and only target admin-equivalent permissions; check the rule's
  limitations in [design.md](design.md) before classifying a result as a bug.
- **Real-world drift:** AWS service behavior, default roles, or resources not
  represented in the snapshot (for example multi-account trust) may differ from
  the offline model.
- **Sanitization check:** verify the sanitized snapshot still loads and has the
  same finding shape as the unsanitized one; if not, the sanitizer changed
  semantics and that is a bug.

## Large-snapshot performance measurement

`scripts/gen_large_snapshot.py` generates a deterministic synthetic account
with configurable roles, users, managed policies, and groups. The default
configuration targets 5,000 base roles, 50 users, 20,000 managed policies, and
10 groups; smaller or larger counts can be passed with `--roles`, `--users`,
`--policies`, and `--groups`. The generator adds one seeded admin role and one
seeded PassRole-to-Lambda path so the report is not empty.

`scripts/measure_analyze.py` runs `python -m iam_pe analyze` in a subprocess and
samples OS peak memory while the process runs. On Windows it samples
`PeakWorkingSetSize` through `GetProcessMemoryInfo`; on Linux it samples
`VmHWM` from `/proc/<pid>/status`. Peak memory is reported in MiB.

### Measured runs

Actual measurements collected on 2026-12-26. Only these configurations were
timed end to end; do not interpret other sizes as measured.

Machine: Intel Core i7-8850H CPU @ 2.60 GHz (6 cores / 12 logical processors),
15.8 GiB RAM, Windows 10 (platform string `Windows-10-10.0.26300-SP0`), Python
3.11.9 (64-bit).

| Configuration | Generated snapshot | Snapshot size | Analyze runtime | Peak memory | Command |
|---------------|--------------------|---------------|-----------------|-------------|---------|
| 100 base roles, 10 users, 200 policies, 2 groups (+ seeded admin/path) | 101 roles, 11 users, 201 managed policies, 2 groups | 74,999 bytes | 1.2405 s | 23.25 MiB | `python scripts/gen_large_snapshot.py --roles 100 --users 10 --policies 200 --groups 2 -o small.json` then `python scripts/measure_analyze.py small.json --format json` |
| 500 base roles, 50 users, 2,000 policies, 10 groups (+ seeded admin/path) | 501 roles, 51 users, 2,001 managed policies, 10 groups | 626,471 bytes | 21.8757 s | 28.25 MiB | `python scripts/gen_large_snapshot.py --roles 500 --users 50 --policies 2000 --groups 10 -o medium.json` then `python scripts/measure_analyze.py medium.json --format json` |
| 1,000 base roles, 50 users, 4,000 policies, 10 groups (+ seeded admin/path) | 1,001 roles, 51 users, 4,001 managed policies, 10 groups | 1,240,471 bytes | 77.109 s | 34.77 MiB | `python scripts/gen_large_snapshot.py --roles 1000 --users 50 --policies 4000 --groups 10 -o large.json` then `python scripts/measure_analyze.py large.json --format json` |

Generation of the 5,000-role / 20,000-policy default was also run and produced
a 6,152,471-byte snapshot in 0.445 s, but a full `analyze` run at that size has
not been measured yet. The analyze cost grows quickly with the number of
principals because several rules evaluate principal/role pairs; report a new
timed row only after actually running it, with the machine and Python version.
