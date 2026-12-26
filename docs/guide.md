# iam-pe — Complete Guide

This guide contains the detailed documentation for `iam-pe`: usage examples,
rule semantics, the AWS export importer, trust analysis, the full scenario
corpus, benchmark methodology and results, limitations, references, and project
layout. For the project overview and quick start, see the [README](../README.md).

## Contents

- [Quick start](#quick-start)
- [Example](#example)
- [How it works](#how-it-works)
- [Chokepoint analysis](#chokepoint-analysis---chokepoints)
- [Importing an AWS export](#importing-an-aws-export-import--convert)
- [Sanitizing snapshots and exports](#sanitizing-snapshots-and-exports-sanitize)
- [Comparing snapshots and exports](#comparing-snapshots-and-exports-diff)
- [Trust / external exposure](#trust--external-exposure-trust)
- [Corpus](#corpus)
- [Benchmark results](#benchmark-results)
- [Limitations of the current slice](#limitations-of-the-current-slice)
- [References and provenance](#references-and-provenance)
- [Project layout](#project-layout)

## Quick start

Requires Python 3.11+.

```bash
python -m pip install -e .
python -m iam_pe analyze corpus/001-passrole-lambda-admin/scenario.json
iam-pe --help                                               # installed console script
python -m pytest
```

`iam-pe` and `python -m iam_pe` are equivalent entry points after an editable
or wheel install. Version `0.2.0` is packaged with `pyproject.toml` and an MIT
license; the tag-triggered release workflow builds and checks distributions
only, and publishing is disabled.

Other commands:

```bash
python -m iam_pe list-rules
python -m iam_pe analyze <snapshot.json> --format json      # machine-readable report
python -m iam_pe analyze <snapshot.json> --format markdown  # report for docs/PRs
python -m iam_pe analyze <snapshot.json> --format mermaid   # flowchart for docs
python -m iam_pe analyze <snapshot.json> --fail-on-finding  # exit code 2 on confirmed findings
python -m iam_pe analyze <snapshot.json> --context aws:MultiFactorAuthPresent=true
python -m iam_pe analyze <snapshot.json> --context-file context.json
python -m iam_pe analyze <snapshot.json> --chokepoints      # ranked enabler cut set
python -m iam_pe analyze <snapshot.json> --chokepoints --include-unconfirmed

python -m iam_pe trust <snapshot.json>                      # trust / external-exposure report
python -m iam_pe trust <snapshot.json> --format json        # iam-pe.trust.report/v1
python -m iam_pe trust <snapshot.json> --fail-on-external   # exit code 2 on external exposure

python -m iam_pe import account-export.json -o snapshot.json  # AWS export -> snapshot
python -m iam_pe sanitize account-export.json -o sanitized.json --map-file local-map.json
python -m iam_pe diff before.json after.json --format markdown
```

Context values are optional. `--context KEY=VALUE` may be repeated (repeating a
key builds a multi-valued context entry); `--context-file` takes a JSON object
mapping condition keys to a scalar or an array of scalars, and `--context`
overrides keys from the file. Keys not supplied stay `UNKNOWN` for conditions
that depend on them, so a conditional chain remains under `unconfirmed` unless
the supplied context resolves it. `analyze --format json` includes a `context`
object only when a non-empty context was supplied.

## Example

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

`corpus/002-passrole-scoped-nonprivileged/scenario.json` (PassRole is scoped to a
role that is not admin-equivalent) and
`corpus/003-passrole-blocked-by-deny/scenario.json` (an explicit `Deny` blocks
the allow) both report no confirmed paths.

Multi-hop example — `corpus/004-assume-role-chain/scenario.json` reports two
findings (`role:deploy-role → role:lambda-admin` and the two-hop chain):

```
[F-002] HIGH  PE-ASSUME-ROLE
  user:alice -> role:lambda-admin
  path: user:alice -> role:deploy-role -> role:lambda-admin
    1. sts:AssumeRole on arn:aws:iam::111122223333:role/deploy-role  [ALLOW]
       what: user:alice is allowed by identity policy to call sts:AssumeRole
       evidence: inline:user:alice:assume-deploy (Allow, sid=AssumeDeployRole)
    2. sts:AssumeRole on arn:aws:iam::111122223333:role/deploy-role  [ALLOW]
       what: role:deploy-role trust policy allows user:alice to assume it
       evidence: trust:role:deploy-role (Allow)
    3. sts:AssumeRole on arn:aws:iam::111122223333:role/lambda-admin  [ALLOW]
       what: role:deploy-role is allowed by identity policy to call sts:AssumeRole
       evidence: inline:role:deploy-role:assume-admin (Allow, sid=AssumeAdminRole)
    4. sts:AssumeRole on arn:aws:iam::111122223333:role/lambda-admin  [ALLOW]
       what: role:lambda-admin trust policy allows role:deploy-role to assume it
       evidence: trust:role:lambda-admin (Allow)
```

An `sts:AssumeRole` step needs both sides: an identity-policy allow for the
caller and an allow in the target role's trust policy (including the documented
principal forms: `"*"`, account ID, account-root ARN, exact ARN). The rules do
not synthesize a caller request context, so without supplied context a trust
statement whose condition uses a supported operator evaluates to `UNKNOWN` for
`PE-ASSUME-ROLE`: the chain is listed under `unconfirmed` instead of `findings`
(scenario 006). Supplying the condition keys with `--context` /
`--context-file` can resolve such a chain to a confirmed finding (or clear it
if the condition is false).

Self-escalation example — `corpus/019-create-policy-version-self/scenario.json`:

```
Scenario: 019-create-policy-version-self
Findings: 1 confirmed, 0 unconfirmed

[F-001] HIGH  PE-CREATE-POLICY-VERSION
  user:alice -> admin-equivalent
    1. iam:CreatePolicyVersion on arn:aws:iam::111122223333:policy/dev-policy  [ALLOW]
       what: Create a new default version of managed policy dev-policy that allows '*' on '*'
       evidence: inline:user:alice:admin-policy-version (Allow, sid=CreateVersion)
    2. * on *  [ALLOW]
       what: After the new default version becomes operative, user:alice is admin-equivalent (policy attached directly)
       evidence: managed:dev-policy (new default version) (Allow, sid=NewAdminVersion)
  remediation: Do not grant iam:CreatePolicyVersion on customer managed policies that are attached to the caller, their groups, or roles they can assume. Restrict policy-version permissions (iam:CreatePolicyVersion, iam:SetDefaultPolicyVersion, iam:DeletePolicyVersion) to administrators, and use permission boundaries / SCPs to cap effective permissions.
```

For self-escalation findings the `target` is the virtual terminal node
`admin-equivalent`, meaning the source principal itself gains admin-equivalent
permissions (`corpus/027-create-policy-version-role-chain/scenario.json` shows a
role that rewrites its own policy and a user who can assume that role, producing
the two-hop path `user:kate -> role:ops-role -> admin-equivalent`).

Managed-policy attachment example — `corpus/029-attach-group-policy-self/scenario.json`
(`user/bob` is a member of the empty group `developers` and may attach managed
policies to it; the rule detects the resulting admin-equivalence through group
membership):

```
Scenario: 029-attach-group-policy-self
Findings: 1 confirmed, 0 unconfirmed

[F-001] HIGH  PE-ATTACH-POLICY
  user:bob -> admin-equivalent
    1. iam:AttachGroupPolicy on arn:aws:iam::111122223333:group/developers  [ALLOW]
       what: Attach arn:aws:iam::aws:policy/AdministratorAccess to group developers
       evidence: inline:user:bob:attach (Allow, sid=AttachToGroup)
    2. * on *  [ALLOW]
       what: After AdministratorAccess is attached to group developers, user:bob is admin-equivalent
       evidence: attached:AdministratorAccess (Allow, sid=AdministratorAccess)
  remediation: Restrict iam:AttachUserPolicy, iam:AttachGroupPolicy and iam:AttachRolePolicy (including wildcards such as iam:Attach*Policy) to administrators. Do not let a principal attach managed policies to itself, to groups it belongs to, or to roles it can assume; where delegation is required, scope the action to specific low-impact policies with aws:PolicyARN conditions, and use permission boundaries / SCPs to cap effective permissions.
```

## How it works

1. **Load** an offline snapshot (`iam-pe.snapshot/v1`) — users, groups, roles,
   trust policies, managed/inline policies (managed policy entries may carry
   version history via `default_version`/`versions`, and optionally the real
   policy `arn`), optional permission boundaries, optional Lambda functions
   (`functions`: function name → `{ "role": "<role name>", "triggers": [...] }`),
   optional EC2 instance profiles (`instance_profiles`: profile name → role
   name or `{"role": "<role name>"}`), and an optional boolean `login_profile`
   per user (default `false`).
2. **Evaluate** each required action with a three-valued evaluator:
   `ALLOW` / `DENY` / `UNKNOWN`. Explicit deny wins; permission boundaries
   filter; conditions are evaluated against the supplied condition context
   (partial context: a missing key is `UNKNOWN`); unsupported operators or
   unparseable values yield `UNKNOWN`, never a silent allow.
3. **Rules** encode escalation primitives:
   - `PE-PASSROLE-LAMBDA`: for a principal `P` and a role `R` — `R` is
     admin-equivalent, `P` may `iam:PassRole` on `R`, `P` may
     `lambda:CreateFunction` and `lambda:InvokeFunction`, and `R` trusts
     `lambda.amazonaws.com`.
   - `PE-PASSROLE-EC2`: for a principal `P` and a role `R` — `R` is
     admin-equivalent, `P` may `iam:PassRole` on `R`, `P` may
     `ec2:RunInstances` on `arn:aws:ec2:<region>:<account>:instance/*`, and `R`
     trusts `ec2.amazonaws.com`. If the role already has an instance profile
     in the snapshot, that satisfies the profile requirement; when the
     snapshot explicitly contains `instance_profiles` (including `{}`) and the
     role has no profile, the chain also requires `iam:CreateInstanceProfile`
     and `iam:AddRoleToInstanceProfile`. Snapshots that omit `instance_profiles`
     keep the legacy assumption that a profile can be made available.
   - `PE-PASSROLE-CLOUDFORMATION`, `PE-PASSROLE-GLUE`, `PE-PASSROLE-ECS`,
     `PE-PASSROLE-SAGEMAKER`, `PE-PASSROLE-DATA-PIPELINE`: the same
     admin-equivalent target + `iam:PassRole` + service trust pattern, with the
     service's work-creation actions on its wildcard resource (for example
     `cloudformation:CreateStack`, `glue:CreateJob` + `glue:StartJobRun`,
     `ecs:RegisterTaskDefinition` + `ecs:RunTask`,
     `sagemaker:CreateNotebookInstance` +
     `sagemaker:CreatePresignedNotebookInstanceUrl`, and
     `datapipeline:CreatePipeline` + `datapipeline:PutPipelineDefinition` +
     `datapipeline:ActivatePipeline`).
   - `PE-UPDATE-FUNCTION-CODE`: for a principal `P` and a Lambda function `F`
     listed in the snapshot with admin-equivalent execution role `R` —
     `P` may `lambda:UpdateFunctionCode` on `F`'s ARN, `P` may invoke `F`
     (`lambda:InvokeFunction`) **or** `F` has an existing event trigger
     (`triggers` non-empty, which supplies a synthetic invocation step), and
     `R` trusts `lambda.amazonaws.com`. Edges point to `R`.
   - `PE-CREATE-ACCESS-KEY`: for a principal `P` (user or role) and an
     admin-equivalent IAM user `U` with `P != U` — `P` may
     `iam:CreateAccessKey` on `U`'s ARN, so `P` can obtain programmatic
     credentials for `U`. Edges point to `U`.
   - `PE-CREATE-SERVICE-CREDENTIAL`: the same credential-takeover model for
     `iam:CreateServiceSpecificCredential` on an admin-equivalent user `U`.
     The report states that real service-specific credentials are scoped to the
     requested service; the snapshot does not model the service name.
   - `PE-CREATE-LOGIN-PROFILE`: for a principal `P` (user or role) and an
     admin-equivalent IAM user `U` with `P != U` and no existing login profile
     (`login_profile: false`) — `P` may `iam:CreateLoginProfile` on `U`'s ARN,
     so `P` can set a console password and sign in as `U`. Edges point to `U`.
   - `PE-UPDATE-LOGIN-PROFILE`: for a principal `P` (user or role) and an
     admin-equivalent IAM user `U` with `P != U` and an existing login profile
     (`login_profile: true`) — `P` may `iam:UpdateLoginProfile` on `U`'s ARN,
     so `P` can reset the console password and sign in as `U`. Edges point to
     `U`.
   - `PE-ASSUME-ROLE`: for a principal `P` and a role `R` — `P`'s identity
     policy allows `sts:AssumeRole` on `R`, and `R`'s trust policy allows `P`
     to assume it. Edges are emitted for every role `R` (not only privileged
     ones) so chains are found.
   - `PE-CREATE-POLICY-VERSION`: for a principal `P` and a customer managed
     policy `M` — `P` may `iam:CreatePolicyVersion` on `M`, and either `M` is
     attached to `P` directly or via a group `P` belongs to, or `M` is attached
     to a role `R` that `P` may assume (identity allow + trust allow). The
     post-modification state is evaluated by replacing `M` with `Allow * on *`
     and probing `*` on `*` through the same evaluator (boundary and explicit
     denies respected). Edges point to the virtual target `admin-equivalent`.
   - `PE-SET-DEFAULT-POLICY-VERSION`: for a principal `P`, a customer managed
     policy `M` with non-default versions, and an existing non-default version
     `V` — `P` may `iam:SetDefaultPolicyVersion` on `M`, and either `M` is
     attached to `P` directly or via a group, or `M` is attached to a role `R`
     that `P` may assume. The post-switch state replaces every attachment of
     `M` with version `V` and probes `*` on `*` through the same evaluator
     (boundary and explicit denies respected). Unlike `PE-CREATE-POLICY-VERSION`,
     the admin document must already exist in the snapshot's version history.
     Edges point to `admin-equivalent`.
   - `PE-ATTACH-POLICY`: `iam:AttachUserPolicy` on the caller's own user ARN,
     `iam:AttachGroupPolicy` on a group the caller belongs to, or
     `iam:AttachRolePolicy` on the caller's own role ARN / another role the
     caller may assume (identity allow + trust allow). Each candidate checks
     the attach call, then adds a synthetic `AdministratorAccess` document
     (`Allow * on *`) to a copy of the affected principal and probes `*` on `*`
     through the same evaluator (boundaries and explicit denies respected).
     Roles that are already admin-equivalent are skipped (their assumption is
     `PE-ASSUME-ROLE`'s finding). Edges point to `admin-equivalent`.
   - `PE-PUT-POLICY`: `iam:PutUserPolicy` on the caller's own user ARN,
     `iam:PutGroupPolicy` on a group the caller belongs to, or
     `iam:PutRolePolicy` on the caller's own role ARN / another role the caller
     may assume (identity allow + trust allow). Each candidate checks the write
     call, then adds a synthetic inline `AdministratorAccess` document
     (`Allow * on *`) to a copy of the affected principal and probes `*` on `*`
     through the same evaluator (boundaries and explicit denies respected).
     Already admin-equivalent roles are skipped. Edges point to
     `admin-equivalent`.
   - `PE-MODIFY-PERMISSIONS-BOUNDARY`: `iam:PutUserPermissionsBoundary` /
     `iam:DeleteUserPermissionsBoundary` on the caller's own user ARN, or
     `iam:PutRolePermissionsBoundary` / `iam:DeleteRolePermissionsBoundary` on
     the caller's own role ARN or an assumable role `R != P` (identity allow +
     trust allow). The post-change state replaces the boundary with a
     permissive `Allow * on *` boundary (Put) or removes it (Delete; requires
     an existing boundary) and probes `*` on `*` through the same evaluator.
     Already admin-equivalent principals are skipped for self-escalation.
     Changing another user's boundary is not modeled (cross-user targets are
     not assumed). Edges point to `admin-equivalent`.
   - `PE-ADD-USER-TO-GROUP`: for a user `P` and a group `G` the user does not
     already belong to, `P` may `iam:AddUserToGroup` on `G`'s ARN. The rule
     adds `G`'s inline and managed policies to a copy of `P` (as the loader
     would for a member) and probes `*` on `*` through the same evaluator
     (boundaries and explicit denies respected). Roles are never candidates
     (roles cannot be group members). Edges point to `admin-equivalent`.
   - `PE-UPDATE-TRUST-POLICY`: for a caller `P` and a role `R` (`P != R`)
     whose current trust policy does not already definitely allow `P`, `P` may
     call `iam:UpdateAssumeRolePolicy` on `R`'s ARN **and** has an identity
     allow for `sts:AssumeRole` on `R`'s ARN. The trust side of the assumption
     is supplied by the rewrite itself (a synthetic ALLOW step stating that the
     rewritten trust policy allows the caller). Edges `P -> R` are emitted for
     every role, privileged or not, so the rule composes with other rules in
     the graph. Roles whose current trust already allows the caller are skipped
     (`PE-ASSUME-ROLE` reports those).
4. **Graph search** (BFS) finds single- and multi-hop paths from non-privileged
   principals to privileged targets (or to `admin-equivalent`); cycles are
   excluded.
5. **Report** as text, JSON (`iam-pe.report/v1`), Markdown or Mermaid. Every
   text, JSON, and Markdown report includes a notices block stating that SCPs,
   session policies, resource-based policies beyond trust-policy handling, and
   parts of permission-boundary semantics are not evaluated, and that confirmed
   paths may still be blocked by unseen controls.

**Definition used in this slice — "admin-equivalent":** a principal whose
effective identity policies (including any permission boundary) allow `*` on
`*`. The definition is intentionally narrow and documented in
[docs/design.md](design.md).

**Conditions:** implemented operators are `StringEquals` / `StringNotEquals`,
`StringLike` / `StringNotLike`, `ArnEquals` / `ArnLike` / `ArnNotEquals` /
`ArnNotLike`, `Bool`, `Null`, `NumericEquals` / `NotEquals` / `LessThan` /
`LessThanEquals` / `GreaterThan` / `GreaterThanEquals`, `Date*` (same
comparisons; ISO-8601 or epoch seconds) and `IpAddress` / `NotIpAddress`
(IPv4/IPv6 address or CIDR). Modifiers `ForAnyValue:`, `ForAllValues:` and
`...IfExists` are supported and combinable. Conditions are AND-combined across
operators/keys; multiple policy values are OR-combined for positive operators
and must all fail for negated ones. With a partial/empty context, an absent
context key yields `UNKNOWN` (so conditional chains remain `unconfirmed`);
`ForAllValues:` with a known-absent key is vacuously true in a complete
context, and `Null` checks presence. Unsupported operators or unparseable
numeric/date/IP values yield `UNKNOWN`.

## Chokepoint analysis (`--chokepoints`)

```bash
python -m iam_pe analyze snapshot.json --chokepoints
python -m iam_pe analyze snapshot.json --chokepoints --include-unconfirmed
python -m iam_pe analyze snapshot.json --chokepoints --format json
python -m iam_pe analyze snapshot.json --chokepoints --format markdown
```

Every finding and unconfirmed step in an `analyze` report exposes an additive
machine-readable `enablers` list alongside the existing `evidence` list. An
enabler identifies a policy statement, trust statement, or permission-boundary
allow that makes the step possible:

- `type`: `policy_statement`, `trust_statement`, or `boundary`;
- `policy`, `effect`, `sid`, `statement_index`, `action`, and `resource` (the
  concrete action/resource evaluated for that step);
- `trust_element` for trust statements (for example
  `Service=lambda.amazonaws.com` or `AWS=arn:aws:iam::...:user/carol`);
- `synthetic: true` for modeled post-change evidence created inside rule probes
  (such as `attached:AdministratorAccess` or `boundary:permissive`).

Boundary allows are included in `enablers` only; the existing `evidence` list
keeps its original shape. Synthetic post-change evidence is shown for
transparency but is excluded from chokepoint candidates because removing a
probe-only document is not an actionable snapshot change. Sources without any
remaining non-synthetic enabler fall back to their available enablers.

`--chokepoints` adds two optional top-level fields to the report:
`chokepoints` (ranked list of selected enablers) and `chokepoint_summary`
(method, candidate/path counts, caveat). This is a deterministic hitting-set
problem over the enablers of the reported paths:

- the candidate count is the number of unique actionable enablers across the
  selected paths;
- when the candidate count is 20 or fewer, the exact minimum hitting set is
  found (with lexicographic tie-breaking);
- above 20 candidates, a deterministic greedy approximation picks the enabler
  covering the most still-uncovered paths at each step, breaking ties by
  enabler ID.

Each ranked entry includes `rank`, `closes`, `total_paths`, a
`closes_text` phrase such as `"closes 3 of 3 paths"`, stable `path_ids`
(plus report-index `finding_ids`), the exact enabler fields (`policy`, `sid`,
`statement_index`, `action`, `resource`, and `trust_element` when applicable;
also mirrored under `enabler`), `alternative_mitigation` derived from the
closing rules' remediation guidance when available, and the method (`exact` or
`greedy`). `chokepoint_summary` records the method, candidate count, total
confirmed/unconfirmed paths, and the caveat.

Confirmed findings are analyzed by default; `--include-unconfirmed` adds
unconfirmed paths to the cut-set input. `chokepoints` is only present when
`--chokepoints` is supplied. Text and Markdown outputs render a Chokepoints
section; Mermaid remains a graph-only view.

These entries are **candidates to review**, not automatic removal
recommendations: removing or restricting an enabler may break legitimate use or
other workloads. The model is statement-level and approximate: a path is
considered hit when it contains a selected enabler, so a step supported by
several independent allow statements may still work after only one is removed;
review the full step evidence, resource scope, conditions, and dependents before
editing. Chokepoint analysis covers the paths present in the report (bounded by
`--max-paths`) and does not replace the general analysis notices.

## Importing an AWS export (`import` / `convert`)

```bash
python -m iam_pe import account-export.json -o snapshot.json \
  [--name NAME] [--account-id 123456789012] [--region us-east-1]
```

`import` reads the offline JSON produced by
`aws iam get-account-authorization-details` (it never calls AWS) and writes an
`iam-pe.snapshot/v1` document that `analyze` can load. It maps users, groups,
roles, policy version history and instance profiles; inlines permission
boundaries as boundary documents; accepts policy documents as objects, JSON
strings or URL-encoded JSON strings; and detects the 12-digit account ID from
ARNs (pass `--account-id` if ambiguous or absent). Name collisions between
AWS-managed and customer-managed policies (or path-qualified policies sharing
a name) are disambiguated as `Name#2`, `Name#3`, … while the real policy ARN is
preserved.

The export format has gaps, so the importer emits warnings on stderr (and the
snapshot still writes unless the input is invalid):

- AWS authorization details do **not** contain IAM login profiles — every
  imported user gets `login_profile: false`, so `PE-CREATE-LOGIN-PROFILE` /
  `PE-UPDATE-LOGIN-PROFILE` results should be treated as advisory until the
  login-profile state is filled in.
- Lambda functions are not part of the export — `functions` is empty, so
  `PE-UPDATE-FUNCTION-CODE` and trigger modeling cannot run on imported data.
- Missing attachments/boundaries referenced by ARN but absent from `Policies`
  are skipped with a warning; a group referenced by a user but missing from
  `GroupDetailList` becomes an empty stub group with a warning.
- `instance_profiles` is always emitted (possibly `{}`), so `PE-PASSROLE-EC2`
  applies strict profile checks: a role without a profile needs
  `iam:CreateInstanceProfile` + `iam:AddRoleToInstanceProfile`.

The importer also accepts a JSON **list** of paginated
`get-account-authorization-details` response objects and merges their detail
lists in order. Missing optional list keys and empty lists are treated as empty.
An incomplete export is rejected with a clear error: `IsTruncated: true` on a
single object, or on the last page of a list, exits 1 instead of silently
producing a partial snapshot. If a multi-page export is truncated, fetch the
remaining page(s) with the AWS CLI `--marker` option and include all pages.

## Sanitizing snapshots and exports (`sanitize`)

```bash
python -m iam_pe sanitize <input.json> -o sanitized.json \
  [--map-file local-sanitize-map.json]
```

`sanitize` accepts either an `iam-pe.snapshot/v1` snapshot or an offline AWS
`get-account-authorization-details` export (a single object or a list of
paginated pages) and writes the same shape with pseudonymized identifiers. It
replaces 12-digit account IDs and user/role/group/policy/function/instance-profile
names deterministically, including references inside inline policies, managed
policy versions, boundary documents, and trust policies. ARNs preserve their
partition, service, region, account field position, resource type, path
separators, and wildcard characters.

The mapping is a fixed per-character substitution for letters and digits. This
keeps the same input name mapped to the same output name everywhere and
preserves IAM wildcard semantics (for example `role/ci-*` continues to match
the pseudonymized name of `ci-deploy`). Policy variables such as
`${aws:username}` are left unchanged. Sanitization is pseudonymization, not
anonymization: name lengths and structural relationships remain visible, and
the optional map file can restore the original identifiers.

`--map-file PATH` writes a local JSON mapping of account IDs and names to their
pseudonyms. Keep that file local and **never commit it**; the CLI prints a
warning when it writes one. If `-o` is omitted, sanitized JSON goes to stdout.

Corpus round-trip tests sanitize all 148 frozen scenarios and verify that
`analyze` verdicts are identical before and after. See
[validation.md](validation.md) for the CloudGoat sandbox protocol, empty
validation results tables, and measured large-snapshot performance.

## Comparing snapshots and exports (`diff`)

```bash
python -m iam_pe diff <before.json> <after.json> \
  [--format text|json|markdown] [--context KEY=VALUE] [--context-file PATH] \
  [--max-paths 50] [--fail-on-new] [--account-id ID] [--region us-east-1]
```

`diff` analyzes both inputs with the same engine and compares paths by their
stable ID. Each input may be an `iam-pe.snapshot/v1` snapshot or an offline AWS
`get-account-authorization-details` export (a single object or a list of
paginated pages); the format is auto-detected and exports reuse the importer.
`--context` and `--context-file` have the same semantics as in `analyze` and
are applied to both sides. `--account-id` and `--region` are optional importer
settings for exports.

Every finding and unconfirmed item in an `analyze` report has an additive
`stable_id` field alongside the existing index-based `id` (`F-001` / `U-001`).
The stable ID is a SHA-256 hash of `(rule_id, source principal, target,
canonical ordered path steps)`, where each step contributes its action
(case-normalized) and resource. Decisions, evidence, descriptions, and report
order are excluded, so an unconfirmed path that becomes confirmed keeps the
same stable ID.

The diff report (`iam-pe.diff.report/v1`) contains:

- `new`: paths present only after, each with `status` `confirmed` or
  `unconfirmed`;
- `resolved`: paths present only before, with their before status;
- `changed`: paths with the same stable ID whose status changed, for example
  `unconfirmed->confirmed` or `confirmed->unconfirmed`;
- `summary` and `unchanged_count`: counts for new (confirmed/unconfirmed),
  resolved (confirmed/unconfirmed), changed, and unchanged paths;
- `notices`: the same analysis limitations as `analyze`.

Text and Markdown output show NEW, RESOLVED, CHANGED, and unchanged count
sections. `--fail-on-new` exits with code 2 when a new confirmed path appears
or an existing path changes to confirmed; newly appearing unconfirmed paths
and transitions away from confirmed do not trigger it. Invalid input exits 1.

Diff compares findings from the same installed `iam-pe` version. Stable IDs
are deterministic within a version; changing rule semantics or the canonical
step definition in a future version can make paths appear new or resolved, so
run both inputs with the same version when comparing.

## Trust / external exposure (`trust`)

`analyze` answers "can an in-account principal reach admin-equivalent
permissions?"; `trust` answers a different question: "who does each role's
trust policy allow to call `sts:AssumeRole`?" It reads the same snapshot and
reports one exposure class per role:

| Class | Meaning |
|-------|---------|
| `public` | Any AWS principal, with no condition that narrows an arbitrary caller (`Principal: "*"` etc.). Non-narrowing guards such as `sts:ExternalId` are listed under `restrictions`. |
| `cross_account_wildcard` | Principals in another account matched by a wildcard (`StringLike` / `ArnLike` on `aws:PrincipalArn`, wildcard account condition). |
| `cross_account_specific` | A named foreign account (root ARN or account ID) or exact foreign principal ARN. |
| `guarded` | A nominal wildcard narrowed by `aws:PrincipalOrgID`, `aws:SourceArn`, `aws:SourceAccount` or `aws:SourceVpce`. |
| `unknown` | Depends on unsupported semantics (`NotPrincipal`, `Federated`, wildcard in a principal ARN, unsupported conditions). |
| `same_account` | Only principals in the role's own account. |
| `none` | No `Allow sts:AssumeRole` for IAM principals (e.g. service-only trust). |

Example — `corpus/012-trust-cross-account-root/scenario.json`:

```
Scenario: 012-trust-cross-account-root
Roles: 1 total, 1 external (public=0, cross_account_wildcard=0, cross_account_specific=1, guarded=0; unknown=0, same_account=0, none=0)

Role: role:partner-admin
  exposure: cross_account_specific
  statement[0] sid=PartnerAccount -> cross_account_specific
    - trust allows any principal in foreign account 999988887777 with no condition
  advisories: cross_account_without_external_id
```

Advisories:

- `cross_account_without_external_id` — cross-account exposure without an
  `sts:ExternalId` condition.
- `wildcard_principal_arn_condition` — a `StringLike` / `ArnLike` condition on
  `aws:PrincipalArn` (scenario 014).
- `service_trust_without_source_conditions` — a service-principal trust
  statement without `aws:SourceArn`, `aws:SourceAccount` or `aws:SourceVpce`
  (scenario 016).

JSON output uses schema `iam-pe.trust.report/v1`. `--fail-on-external` exits
with code 2 when any role is `public`, `cross_account_wildcard`,
`cross_account_specific` or `guarded`. Details and limitations (e.g. `Deny`
statements are not netted against exposure classes) are in
[docs/design.md](design.md#trust--external-exposure-analysis-trust-command).

## Corpus

`corpus/` holds labeled offline scenarios. It is written and committed **before**
the rules it tests (see git history), and labels are frozen
([corpus/CHANGELOG.md](../corpus/CHANGELOG.md)).

| ID | Title | Ground truth |
|----|-------|--------------|
| [001](../corpus/001-passrole-lambda-admin/README.md) | PassRole to a privileged role via Lambda | escalation |
| [002](../corpus/002-passrole-scoped-nonprivileged/README.md) | PassRole scoped to a non-privileged role | no escalation |
| [003](../corpus/003-passrole-blocked-by-deny/README.md) | PassRole allow overridden by an explicit Deny | no escalation |
| [004](../corpus/004-assume-role-chain/README.md) | AssumeRole chain to a privileged role | escalation (2 hops) |
| [005](../corpus/005-assume-role-trust-mismatch/README.md) | AssumeRole identity allow without a matching trust policy | no escalation |
| [006](../corpus/006-assume-role-conditional-trust/README.md) | AssumeRole with a conditional trust policy | unconfirmed chain |
| [007](../corpus/007-assume-role-account-root-trust/README.md) | AssumeRole with an account-root trust principal | escalation |
| [008](../corpus/008-assume-role-no-identity-permission/README.md) | AssumeRole trust allow without an identity permission | no escalation |
| [009](../corpus/009-assume-role-public-trust/README.md) | AssumeRole with a public trust policy | escalation |
| [010](../corpus/010-trust-public/README.md) | Trust policy with `Principal: "*"` and no condition | trust exposure: `public` |
| [011](../corpus/011-trust-org-guarded/README.md) | Wildcard trust guarded by `aws:PrincipalOrgID` | trust exposure: `guarded` |
| [012](../corpus/012-trust-cross-account-root/README.md) | Trust to another account's root | trust exposure: `cross_account_specific` + missing-ExternalId advisory |
| [013](../corpus/013-trust-cross-account-external-id/README.md) | Cross-account trust with `sts:ExternalId` | trust exposure: `cross_account_specific`, restriction `sts:ExternalId` |
| [014](../corpus/014-trust-wildcard-principal-arn/README.md) | Wildcard `StringLike` condition on `aws:PrincipalArn` | trust exposure: `cross_account_wildcard` |
| [015](../corpus/015-trust-cross-account-specific-principal/README.md) | Trust to a specific role in another account | trust exposure: `cross_account_specific` |
| [016](../corpus/016-trust-service-without-source/README.md) | Service principal trust without source restrictions | trust exposure: `none` (IAM), service-trust advisory |
| [017](../corpus/017-trust-service-with-source-account/README.md) | Service principal trust with `aws:SourceAccount` | trust exposure: `none` (IAM), restriction `aws:SourceAccount` |
| [018](../corpus/018-trust-same-account-root/README.md) | Trust to the role's own account root | trust exposure: `same_account` |
| [019](../corpus/019-create-policy-version-self/README.md) | CreatePolicyVersion on a managed policy attached to the caller | escalation (`user:alice` → `admin-equivalent`) |
| [020](../corpus/020-create-policy-version-group/README.md) | CreatePolicyVersion on a managed policy attached to the caller's group | escalation (`user:bob` → `admin-equivalent`) |
| [021](../corpus/021-create-policy-version-other-user/README.md) | CreatePolicyVersion on a policy attached only to another user | no escalation |
| [022](../corpus/022-create-policy-version-deny/README.md) | CreatePolicyVersion allow overridden by an explicit Deny | no escalation |
| [023](../corpus/023-create-policy-version-assume-role/README.md) | CreatePolicyVersion on a policy attached to a role the caller can assume | escalation (`user:grace` → `admin-equivalent`) |
| [024](../corpus/024-create-policy-version-role-trust-mismatch/README.md) | CreatePolicyVersion on a role's policy without permission to assume the role | no escalation |
| [025](../corpus/025-create-policy-version-boundary/README.md) | Permission boundary blocks the resulting admin-equivalence | no escalation |
| [026](../corpus/026-create-policy-version-conditional/README.md) | CreatePolicyVersion behind an unresolved condition | unconfirmed chain |
| [027](../corpus/027-create-policy-version-role-chain/README.md) | Role self-escalation through CreatePolicyVersion, inherited by a caller | escalation (2 findings, 2 hops) |
| [028](../corpus/028-attach-user-policy-self/README.md) | AttachUserPolicy on the caller's own user | escalation (`user:alice` → `admin-equivalent`) |
| [029](../corpus/029-attach-group-policy-self/README.md) | AttachGroupPolicy on a group the caller belongs to | escalation (`user:bob` → `admin-equivalent`) |
| [030](../corpus/030-attach-role-policy-assume/README.md) | AttachRolePolicy on a role the caller can assume | escalation (`user:grace` → `admin-equivalent`) |
| [031](../corpus/031-attach-role-policy-self/README.md) | AttachRolePolicy on the role's own ARN | escalation (`role:ops-role` → `admin-equivalent`) |
| [032](../corpus/032-attach-user-policy-other-user/README.md) | AttachUserPolicy on another user only | no escalation |
| [033](../corpus/033-attach-policy-deny/README.md) | AttachUserPolicy allow overridden by an explicit Deny | no escalation |
| [034](../corpus/034-attach-policy-boundary/README.md) | Permission boundary blocks the result of attaching AdministratorAccess | no escalation |
| [035](../corpus/035-attach-policy-conditional/README.md) | AttachUserPolicy behind an unresolved condition | unconfirmed chain |
| [036](../corpus/036-attach-role-policy-trust-mismatch/README.md) | AttachRolePolicy on a role the caller may not assume | no escalation |
| [037](../corpus/037-attach-role-policy-already-privileged/README.md) | AttachRolePolicy on an already-privileged role | escalation (`user:kate` → `role:lambda-admin`, `PE-ASSUME-ROLE` only) |
| [038](../corpus/038-put-user-policy-self/README.md) | PutUserPolicy on the caller's own user | escalation (`user:alice` → `admin-equivalent`) |
| [039](../corpus/039-put-group-policy-self/README.md) | PutGroupPolicy on a group the caller belongs to | escalation (`user:bob` → `admin-equivalent`) |
| [040](../corpus/040-put-role-policy-assume/README.md) | PutRolePolicy on a role the caller can assume | escalation (`user:grace` → `admin-equivalent`) |
| [041](../corpus/041-put-role-policy-self/README.md) | PutRolePolicy on the role's own ARN | escalation (`role:ops-role` → `admin-equivalent`) |
| [042](../corpus/042-put-policy-other-user/README.md) | PutUserPolicy on another user only | no escalation |
| [043](../corpus/043-put-policy-deny/README.md) | PutUserPolicy allow overridden by an explicit Deny | no escalation |
| [044](../corpus/044-put-policy-boundary/README.md) | Permission boundary blocks the result of writing an inline admin policy | no escalation |
| [045](../corpus/045-put-policy-conditional/README.md) | PutUserPolicy behind an unresolved condition | unconfirmed chain |
| [046](../corpus/046-put-role-policy-trust-mismatch/README.md) | PutRolePolicy on a role the caller may not assume | no escalation |
| [047](../corpus/047-add-user-to-group-self/README.md) | AddUserToGroup on a group with an inline admin policy | escalation (`user:alice` → `admin-equivalent`) |
| [048](../corpus/048-add-user-to-group-managed-policy/README.md) | AddUserToGroup on a group with a managed admin policy | escalation (`user:bob` → `admin-equivalent`) |
| [049](../corpus/049-add-user-to-group-already-member/README.md) | Caller is already a member of the admin group | no escalation |
| [050](../corpus/050-add-user-to-group-not-admin/README.md) | AddUserToGroup on a group that is not admin-equivalent | no escalation |
| [051](../corpus/051-add-user-to-group-deny/README.md) | AddUserToGroup allow overridden by an explicit Deny | no escalation |
| [052](../corpus/052-add-user-to-group-boundary/README.md) | Permission boundary blocks the result of joining an admin group | no escalation |
| [053](../corpus/053-add-user-to-group-conditional/README.md) | AddUserToGroup behind an unresolved condition | unconfirmed chain |
| [054](../corpus/054-add-user-to-group-role-caller/README.md) | A role has AddUserToGroup on an admin group | no escalation |
| [055](../corpus/055-update-trust-policy-self/README.md) | Rewrite an admin role's trust policy and assume it | escalation (`user:alice` → `role:admin-role`) |
| [056](../corpus/056-update-trust-policy-no-assume-permission/README.md) | UpdateAssumeRolePolicy without sts:AssumeRole | no escalation |
| [057](../corpus/057-update-trust-policy-deny-assume/README.md) | UpdateAssumeRolePolicy allow overridden by an explicit Deny on sts:AssumeRole | no escalation |
| [058](../corpus/058-update-trust-policy-deny-update/README.md) | Rewriting the trust policy is explicitly denied | no escalation |
| [059](../corpus/059-update-trust-policy-conditional/README.md) | UpdateAssumeRolePolicy behind an unresolved condition | unconfirmed chain |
| [060](../corpus/060-update-trust-policy-chain/README.md) | Rewrite trust of a non-privileged role that can escalate itself | escalation (`role:ops-role` → `admin-equivalent`; `user:bob` → `role:ops-role` → `admin-equivalent`) |
| [061](../corpus/061-update-trust-policy-already-trusted/README.md) | Caller is already trusted by the role | escalation (`user:carol` → `role:admin-role`, `PE-ASSUME-ROLE`) |
| [062](../corpus/062-update-trust-policy-role-caller/README.md) | A role rewrites another role's trust policy and assumes it | escalation (`role:ops-role` → `role:admin-role`) |
| [063](../corpus/063-update-trust-policy-not-admin/README.md) | Rewriting trust of a role that is not admin-equivalent | no escalation |
| [064](../corpus/064-update-trust-policy-boundary/README.md) | Permission boundary blocks the sts:AssumeRole step | no escalation |
| [065](../corpus/065-update-trust-policy-assume-other-role/README.md) | UpdateAssumeRolePolicy and sts:AssumeRole scoped to different roles | no escalation |
| [066](../corpus/066-passrole-ec2-admin/README.md) | PassRole + ec2:RunInstances to an admin EC2 role | escalation (`user:alice` → `role:ec2-admin`) |
| [067](../corpus/067-passrole-ec2-scoped-instance/README.md) | PassRole + ec2:RunInstances scoped to instance resources | escalation (`user:alice` → `role:ec2-admin`) |
| [068](../corpus/068-passrole-ec2-no-runinstances/README.md) | PassRole without ec2:RunInstances | no escalation |
| [069](../corpus/069-passrole-ec2-no-passrole/README.md) | ec2:RunInstances without iam:PassRole | no escalation |
| [070](../corpus/070-passrole-ec2-untrusted/README.md) | Target role does not trust ec2.amazonaws.com | no escalation |
| [071](../corpus/071-passrole-ec2-deny-runinstances/README.md) | ec2:RunInstances allow overridden by an explicit Deny | no escalation |
| [072](../corpus/072-passrole-ec2-conditional/README.md) | PassRole behind an unresolved condition | unconfirmed chain |
| [073](../corpus/073-passrole-ec2-runinstances-ami-only/README.md) | ec2:RunInstances scoped to an AMI resource only | no escalation |
| [074](../corpus/074-passrole-ec2-role-caller/README.md) | A role passes an admin EC2 role to an instance | escalation (`role:ops-role` → `role:ec2-admin`) |
| [075](../corpus/075-passrole-ec2-boundary/README.md) | Permission boundary blocks ec2:RunInstances | no escalation |
| [076](../corpus/076-passrole-ec2-not-admin/README.md) | Passed EC2 role is not admin-equivalent | no escalation |
| [077](../corpus/077-update-function-code-self/README.md) | Update a Lambda function's code backed by an admin role | escalation (`user:alice` → `role:lambda-admin`) |
| [078](../corpus/078-update-function-code-wildcard-function/README.md) | UpdateFunctionCode on a wildcard function ARN | escalation (`user:bob` → `role:lambda-admin`) |
| [079](../corpus/079-update-function-code-no-invoke/README.md) | UpdateFunctionCode without lambda:InvokeFunction | no escalation |
| [080](../corpus/080-update-function-code-no-update/README.md) | lambda:InvokeFunction without lambda:UpdateFunctionCode | no escalation |
| [081](../corpus/081-update-function-code-deny/README.md) | UpdateFunctionCode allow overridden by an explicit Deny | no escalation |
| [082](../corpus/082-update-function-code-conditional/README.md) | UpdateFunctionCode behind an unresolved condition | unconfirmed chain |
| [083](../corpus/083-update-function-code-not-admin/README.md) | Function execution role is not admin-equivalent | no escalation |
| [084](../corpus/084-update-function-code-untrusted/README.md) | Function role does not trust lambda.amazonaws.com | no escalation |
| [085](../corpus/085-update-function-code-role-caller/README.md) | A role updates the code of an admin-backed function | escalation (`role:ops-role` → `role:lambda-admin`) |
| [086](../corpus/086-update-function-code-boundary/README.md) | Permission boundary blocks lambda:InvokeFunction | no escalation |
| [087](../corpus/087-update-function-code-other-function/README.md) | Update permissions scoped to a different, non-admin function | no escalation |
| [088](../corpus/088-update-function-code-conditional-trust/README.md) | Function role's Lambda trust policy has an unresolved condition | unconfirmed chain |
| [089](../corpus/089-create-access-key-admin/README.md) | CreateAccessKey for an admin-equivalent user | escalation (`user:alice` → `user:admin-user`) |
| [090](../corpus/090-create-access-key-wildcard/README.md) | CreateAccessKey on a wildcard user ARN | escalation (`user:bob` → `user:admin-user`) |
| [091](../corpus/091-create-access-key-self/README.md) | CreateAccessKey scoped to the caller's own user | no escalation |
| [092](../corpus/092-create-access-key-deny/README.md) | CreateAccessKey allow overridden by an explicit Deny | no escalation |
| [093](../corpus/093-create-access-key-conditional/README.md) | CreateAccessKey behind an unresolved condition | unconfirmed chain |
| [094](../corpus/094-create-access-key-not-admin/README.md) | CreateAccessKey for a non-privileged user | no escalation |
| [095](../corpus/095-create-access-key-role-caller/README.md) | A role creates an access key for an admin user | escalation (`role:ops-role` → `user:admin-user`) |
| [096](../corpus/096-create-access-key-boundary/README.md) | Permission boundary blocks CreateAccessKey | no escalation |
| [097](../corpus/097-create-access-key-multi-hop/README.md) | Assume a role that creates an access key for an admin user | escalation (2 findings, 2 hops) |
| [098](../corpus/098-create-access-key-multiple-admins/README.md) | Wildcard CreateAccessKey exposes multiple admin users | escalation (one finding per admin user) |
| [099](../corpus/099-create-policy-version-htc/README.md) | CreatePolicyVersion (Hacking The Cloud transcription) | escalation (`user:bob` → `admin-equivalent`) |
| [100](../corpus/100-attach-user-policy-htc/README.md) | AttachUserPolicy (Hacking The Cloud transcription) | escalation (`user:carol` → `admin-equivalent`) |
| [101](../corpus/101-passrole-lambda-htc/README.md) | PassRole + Lambda CreateFunction/InvokeFunction (Hacking The Cloud transcription) | escalation (`user:dave` → `role:lambda-admin`) |
| [102](../corpus/102-passrole-ec2-htc/README.md) | PassRole + EC2 RunInstances (Hacking The Cloud transcription) | escalation (`user:erin` → `role:ec2-admin`) |
| [103](../corpus/103-create-access-key-htc/README.md) | CreateAccessKey (Hacking The Cloud transcription) | escalation (`user:frank` → `user:admin-user`) |
| [104](../corpus/104-add-user-to-group-htc/README.md) | AddUserToGroup (Hacking The Cloud transcription) | escalation (`user:grace` → `admin-equivalent`) |
| [105](../corpus/105-set-default-version-self/README.md) | SetDefaultPolicyVersion on a policy attached to the caller | escalation (`user:alice` → `admin-equivalent`) |
| [106](../corpus/106-set-default-version-group/README.md) | SetDefaultPolicyVersion on a policy attached to the caller's group | escalation (`user:bob` → `admin-equivalent`) |
| [107](../corpus/107-set-default-version-role-assume/README.md) | SetDefaultPolicyVersion on a role's policy the caller can assume | escalation (`user:grace` → `admin-equivalent`) |
| [108](../corpus/108-set-default-version-role-trust-mismatch/README.md) | SetDefaultPolicyVersion on a role's policy without permission to assume it | no escalation |
| [109](../corpus/109-set-default-version-deny/README.md) | SetDefaultPolicyVersion allow overridden by an explicit Deny | no escalation |
| [110](../corpus/110-set-default-version-boundary/README.md) | Permission boundary blocks the resulting admin-equivalence | no escalation |
| [111](../corpus/111-set-default-version-no-admin-version/README.md) | SetDefaultPolicyVersion when no admin version exists | no escalation |
| [112](../corpus/112-set-default-version-conditional/README.md) | SetDefaultPolicyVersion behind an unresolved condition | unconfirmed chain |
| [113](../corpus/113-set-default-version-role-chain/README.md) | Role self-escalation through SetDefaultPolicyVersion, inherited by a caller | escalation (2 findings, 2 hops) |
| [114](../corpus/114-set-default-version-other-user/README.md) | SetDefaultPolicyVersion on a policy attached only to another user | no escalation |
| [115](../corpus/115-create-login-profile/README.md) | CreateLoginProfile for an admin-equivalent user without a login profile | escalation (`user:alice` → `user:admin-user`) |
| [116](../corpus/116-create-login-profile-multi-hop/README.md) | AssumeRole into a role that can create a login profile for an admin user | escalation (2 findings, 2 hops) |
| [117](../corpus/117-create-login-profile-already-exists/README.md) | CreateLoginProfile when the target already has a login profile | no escalation |
| [118](../corpus/118-update-login-profile/README.md) | UpdateLoginProfile for an admin-equivalent user with a login profile | escalation (`user:alice` → `user:admin-user`) |
| [119](../corpus/119-update-login-profile-no-profile/README.md) | UpdateLoginProfile when the target has no login profile | no escalation |
| [120](../corpus/120-create-login-profile-deny/README.md) | CreateLoginProfile allow overridden by an explicit Deny | no escalation |
| [121](../corpus/121-create-login-profile-conditional/README.md) | CreateLoginProfile behind an unresolved condition | unconfirmed chain |
| [122](../corpus/122-create-login-profile-not-admin/README.md) | CreateLoginProfile for a non-privileged user | no escalation |
| [123](../corpus/123-update-login-profile-wildcard/README.md) | UpdateLoginProfile on a wildcard user ARN | escalation (`user:alice` → `user:admin-user`) |
| [124](../corpus/124-create-login-profile-caller-boundary/README.md) | Caller permission boundary blocks CreateLoginProfile | no escalation |
| [125](../corpus/125-update-login-profile-target-boundary/README.md) | Target user capped by a permission boundary is not admin-equivalent | no escalation |
| [126](../corpus/126-create-service-credential-admin/README.md) | CreateServiceSpecificCredential for an admin-equivalent user | escalation (`user:alice` → `user:admin-user`) |
| [127](../corpus/127-create-service-credential-conditional/README.md) | CreateServiceSpecificCredential behind an unresolved condition | unconfirmed chain |
| [128](../corpus/128-create-service-credential-deny/README.md) | CreateServiceSpecificCredential allow overridden by an explicit Deny | no escalation |
| [129](../corpus/129-put-user-boundary-self/README.md) | PutUserPermissionsBoundary replaces the caller's restrictive boundary | escalation (`user:alice` → `admin-equivalent`) |
| [130](../corpus/130-delete-role-boundary-self/README.md) | DeleteRolePermissionsBoundary removes the role's restrictive boundary | escalation (`role:ops-role` → `admin-equivalent`) |
| [131](../corpus/131-put-role-boundary-assume/README.md) | PutRolePermissionsBoundary on an assumable role removes its boundary | escalation (`user:bob` → `admin-equivalent`) |
| [132](../corpus/132-put-boundary-without-admin-identity/README.md) | PutUserPermissionsBoundary without admin identity permissions | no escalation |
| [133](../corpus/133-passrole-cloudformation-confirmed/README.md) | PassRole to an admin role via CloudFormation CreateStack | escalation (`user:alice` → `role:cloudformation-admin`) |
| [134](../corpus/134-passrole-cloudformation-no-create/README.md) | PassRole to an admin role without cloudformation:CreateStack | no escalation |
| [135](../corpus/135-passrole-cloudformation-untrusted/README.md) | CloudFormation CreateStack with a role that does not trust CloudFormation | no escalation |
| [136](../corpus/136-passrole-glue-confirmed/README.md) | PassRole to an admin role via AWS Glue CreateJob and StartJobRun | escalation (`user:alice` → `role:glue-admin`) |
| [137](../corpus/137-passrole-glue-no-start/README.md) | PassRole to an admin role via Glue without StartJobRun | no escalation |
| [138](../corpus/138-passrole-ecs-confirmed/README.md) | PassRole to an admin task role via Amazon ECS | escalation (`user:alice` → `role:ecs-admin`) |
| [139](../corpus/139-passrole-ecs-conditional/README.md) | PassRole to an admin task role via ECS behind an unresolved condition | unconfirmed chain |
| [140](../corpus/140-passrole-sagemaker-confirmed/README.md) | PassRole to an admin role via Amazon SageMaker notebook instance | escalation (`user:alice` → `role:sagemaker-admin`) |
| [141](../corpus/141-passrole-sagemaker-no-presigned/README.md) | PassRole to an admin role via SageMaker without presigned URL permission | no escalation |
| [142](../corpus/142-passrole-datapipeline-confirmed/README.md) | PassRole to an admin role via AWS Data Pipeline | escalation (`user:alice` → `role:datapipeline-admin`) |
| [143](../corpus/143-passrole-datapipeline-missing-activate/README.md) | PassRole to an admin role via Data Pipeline without ActivatePipeline | no escalation |
| [144](../corpus/144-passrole-ec2-existing-profile/README.md) | PassRole + EC2 RunInstances with an existing instance profile | escalation (`user:alice` → `role:ec2-admin`) |
| [145](../corpus/145-passrole-ec2-create-profile/README.md) | PassRole + EC2 RunInstances with instance-profile creation permissions | escalation (`user:alice` → `role:ec2-admin`) |
| [146](../corpus/146-passrole-ec2-missing-create-profile/README.md) | PassRole + EC2 RunInstances without instance-profile creation permissions | no escalation |
| [147](../corpus/147-update-function-code-trigger/README.md) | UpdateFunctionCode on a triggered Lambda function without InvokeFunction | escalation (`user:alice` → `role:lambda-admin`) |
| [148](../corpus/148-update-function-code-trigger-deny-update/README.md) | UpdateFunctionCode on a triggered Lambda function with an explicit Deny on update | no escalation |

`tests/test_corpus.py` checks every scenario's escalation ground truth against
its `expected.json`; `tests/test_trust_corpus.py` checks the `trust` block for
scenarios 010–018; `tests/test_aws_import.py` round-trips corpus snapshots
through the AWS export importer and compares the analysis (skipping snapshots
whose semantics the AWS export cannot express: Lambda functions, login
profiles, and legacy EC2 snapshots without explicit instance profiles).

## Benchmark results

Measured on 2026-12-26 against the frozen 148-scenario corpus, offline with no
AWS credentials or API calls: Cloudsplaining 0.9.1 (`scan`, plus the
`--flag-all-risky-actions` sensitivity run) and Principal Mapper
(`principalmapper`) 1.1.5 through its offline library functions. Method,
environment setup, raw output and per-scenario analysis are in
[benchmark/README.md](../benchmark/README.md) and
[benchmark/results.md](../benchmark/results.md); the machine-readable matrix is
[benchmark/results.csv](../benchmark/results.csv).

| Ground truth (n) | Cloudsplaining: flagged / not | Cloudsplaining `-aR`: flagged / not | PMapper: flagged / not |
|------------------|-------------------------------|-------------------------------------|------------------------|
| `confirmed` (60) | 41 / 19 | 46 / 14 | 38 / 22 |
| `none` (65) | 45 / 20 | 45 / 20 | 12 / 53 |
| `unconfirmed-only` (14) | 10 / 4 | 10 / 4 | 1 / 13 |
| `trust-exposure` (9) | not_applicable | not_applicable | not_applicable |

These counts are scenario-level verdicts, not accuracy scores: the tools answer
different questions. Cloudsplaining reports policy-document findings (so it
flags already-admin targets' policies and unconstrained caller policies
neutralized by denies or boundaries, and misses resource-scoped escalation
permissions, including the login-profile caller policies in scenarios
115–125 and the new-rule caller policies in scenarios 126–148); PMapper is
graph-based but differs in modeled techniques and preconditions
(cross-principal policy modification, `iam:AddUserToGroup`,
`iam:SetDefaultPolicyVersion`, `iam:UpdateLoginProfile` with authorization
details that lack login-profile data, `iam:CreateServiceSpecificCredential`,
self permission-boundary modification, the service PassRole chains not part of
the offline probe, permission boundaries marked as admin, UpdateAssumeRolePolicy
without `sts:AssumeRole`, UpdateFunctionCode without examining Lambda triggers,
literal `*` resource probes for EC2/Lambda creation, and its handling of an
empty `InstanceProfileList` for EC2 instance-profile creation checks — see
scenario 146). Details and scenario references are in
[benchmark/results.md](../benchmark/results.md).

IAM Access Analyzer is compared in the trust/external-access table only
([benchmark/results.md](../benchmark/results.md#trust--external-access-iam-access-analyzer-table-only)).
It is a live-account service, cannot consume offline snapshots, and was not
run; no claim is made about its findings on the corpus.

## Limitations of the current slice

- Conditions: the implemented operator set is listed under "How it works";
  other operators (`BinaryEquals`, `...IfExists` on unsupported bases, etc.)
  remain `UNKNOWN`. Conditions are evaluated against the context supplied via
  `--context` / `--context-file` (empty by default): a context key that is not
  supplied is `UNKNOWN` for positive operators, so conditional chains stay
  under `unconfirmed` unless the context resolves every condition along the
  chain. `ForAllValues:` / `IfExists` follow AWS semantics for absent keys, and
  `Null` checks presence. The `trust` command still classifies conditions
  structurally and does not use the evaluation context.
- Trust policies: `lambda.amazonaws.com` (`PE-PASSROLE-LAMBDA`),
  `ec2.amazonaws.com` (`PE-PASSROLE-EC2`), and `cloudformation.amazonaws.com` /
  `glue.amazonaws.com` / `ecs-tasks.amazonaws.com` /
  `sagemaker.amazonaws.com` / `datapipeline.amazonaws.com` for the service
  PassRole chains; for `PE-ASSUME-ROLE`, IAM callers are matched against `"*"`,
  account ID, account-root ARN or exact ARN (wildcards inside an ARN are not
  matched; `Federated` / `CanonicalUser` entries are not modeled);
  `NotPrincipal` yields `UNKNOWN`.
- Trust exposure (`trust` command): `Deny` statements in trust policies are not
  netted against exposure classes; only `sts:AssumeRole` is analyzed (not
  `AssumeRoleWithSAML` / `AssumeRoleWithWebIdentity`); conditions are inspected
  structurally (recognised guard keys only) — other keys make the statement
  `unknown`.
- Snapshots are single-account: cross-account trust exposure is reported by the
  `trust` command, not as an edge in `analyze`.
- The top-level `rule` field of a finding is the first edge's rule; per-edge
  rules are in `edges`. The `target` is a principal ID or, for self-escalation
  findings, the virtual node `admin-equivalent`.
- `PE-CREATE-POLICY-VERSION`: the rule assumes a free policy-version slot
  exists (AWS allows five versions per managed policy; `iam:DeletePolicyVersion`
  is not modeled). Modifying a policy attached to a different user without a
  way to assume that user is not reported as an escalation for the caller. When
  several policies are exploitable for the same source, one witness
  edge/finding is reported (first exploitable policy in sorted order).
  `iam:SetDefaultPolicyVersion` is handled by `PE-SET-DEFAULT-POLICY-VERSION`
  when the snapshot includes policy version history (the single-document
  managed-policy shorthand carries only one `v1` version, so older versions are
  invisible unless represented with the version wrapper). AWS-managed policies
  (real ARN with account segment `aws`, e.g. from `import`) are skipped because
  the AWS API does not allow mutating them; a policy entry with an explicit
  `arn` uses that ARN as the rule's target resource.
- `PE-SET-DEFAULT-POLICY-VERSION`: only existing non-default versions present
  in the snapshot's version history are considered; it does not model creating
  versions (that is `PE-CREATE-POLICY-VERSION`) or the AWS five-version quota
  and `iam:DeletePolicyVersion`. A policy entry written as a single document is
  shorthand for one `v1` version; a version wrapper
  `{ "default_version": "...", "versions": { ... } }` is required to expose
  additional versions. Like `PE-CREATE-POLICY-VERSION`, modifying a policy
  attached to a different user without a way to assume that user is not
  reported as the caller's escalation, and when several (policy, version)
  candidates are exploitable for the same source, one witness edge/finding is
  reported (first in sorted order). Managed-policy `arn` entries from
  `import` are honored and AWS-managed policies are skipped (see the
  `PE-CREATE-POLICY-VERSION` limitations).
- `PE-ATTACH-POLICY`: models `iam:AttachUserPolicy`, `iam:AttachGroupPolicy`
  and `iam:AttachRolePolicy` with the AWS managed policy
  `arn:aws:iam::aws:policy/AdministratorAccess` as the attached policy (other
  admin-granting managed policies are covered by the same capability). Attaching
  to another user or to a group the caller is not a member of is not reported as
  the caller's escalation. Roles that are already admin-equivalent are skipped
  to avoid a duplicate of `PE-ASSUME-ROLE`. Permission-boundary changes are
  modeled separately by `PE-MODIFY-PERMISSIONS-BOUNDARY`. Snapshots retain user
  group membership (`groups` list) even for groups with no policies.
- `PE-PUT-POLICY`: models `iam:PutUserPolicy`, `iam:PutGroupPolicy` and
  `iam:PutRolePolicy` with a synthetic inline document allowing `*` on `*`.
  Writing an inline policy on another user, or on a group the caller is not a
  member of, is not reported as the caller's escalation. Roles that are already
  admin-equivalent are skipped to avoid a duplicate of `PE-ASSUME-ROLE`. When
  several candidates are exploitable for the same source, one witness
  edge/finding is reported.
- `PE-MODIFY-PERMISSIONS-BOUNDARY`: `Put*PermissionsBoundary` is modeled by
  replacing the boundary with a permissive `Allow * on *` document and probing
  `*` on `*`; `Delete*PermissionsBoundary` requires an existing boundary and
  probes with the boundary removed. Explicit denies in other policies still
  apply. Cross-user targets are not modeled (changing another user's boundary
  does not let the caller act as that user; a user that can self-escalate is
  reported on its own edge). Boundary changes on an admin-equivalent role are
  skipped, and when several candidates work for the same source one witness
  edge/finding is reported.
- `PE-CREATE-SERVICE-CREDENTIAL`: follows the same takeover model as
  `PE-CREATE-ACCESS-KEY` (target must be another admin-equivalent user), but
  real AWS service-specific credentials are scoped to a single requested
  service (for example CodeCommit Git credentials) rather than granting full
  IAM administrator access. The snapshot does not model the requested service
  name, existing service-specific credentials, or the per-service scope; the
  finding's step description states this scope limitation explicitly.
- Service PassRole chains (`PE-PASSROLE-CLOUDFORMATION`, `PE-PASSROLE-GLUE`,
  `PE-PASSROLE-ECS`, `PE-PASSROLE-SAGEMAKER`, `PE-PASSROLE-DATA-PIPELINE`):
  each requires the listed service actions on a wildcard service resource and
  the service principal in the target role's trust policy. Existing service
  resources (stacks, jobs, task definitions, notebook instances, pipelines)
  are not modeled, so only the work-creation path is checked; policies scoped
  to named resources or narrower action sets that would still be exploitable
  are not matched. For ECS, `ecs:RegisterTaskDefinition` is required because
  existing task definitions are not modeled. For SageMaker, both notebook
  creation and presigned-URL generation are required. Like the other PassRole
  rules, only admin-equivalent target roles are reported and self-PassRole is
  skipped.
- `PE-ADD-USER-TO-GROUP`: only self-addition by a user is modeled (the caller
  adds itself to the group). Roles are not candidates because IAM roles cannot
  be members of groups; a role with `iam:AddUserToGroup` could add a user but
  that is not reported as the role's own escalation. Groups the caller already
  belongs to are skipped (adding an existing member is a no-op). Adding another
  user to an admin group is subsumed by self-addition (the same permission
  lets the caller add itself), so it is not reported separately. When several
  groups would make the caller admin-equivalent, one witness edge/finding is
  reported (first matching group in sorted order).
- `PE-UPDATE-TRUST-POLICY`: both `iam:UpdateAssumeRolePolicy` and an identity
  `sts:AssumeRole` allow on the role ARN are required (rewriting the trust
  policy alone cannot grant the identity permission to call `sts:AssumeRole`).
  The trust side of the step is synthetic: the rule asserts that the caller
  can write a trust policy allowing itself (no condition or Principal
  restrictions on the attacker-written document are enumerated). Roles whose
  current trust policy already definitely allows the caller are skipped because
  `PE-ASSUME-ROLE` reports them; a conditional current trust (UNKNOWN) is not
  skipped, so the confirmed rewrite finding can appear alongside the
  unconfirmed `PE-ASSUME-ROLE` chain. Self-target (`P == R`) is skipped. Role
  ARNs use the path-less form `arn:aws:iam::<account-id>:role/<name>`.
- Lambda function resource scoping uses the wildcard function ARN
  (`...:function:*`), so policies scoped to a specific function name or prefix
  are not matched. See
  [docs/design.md](design.md#known-limitations-of-this-rule).
- `PE-PASSROLE-EC2`: the launch step probes `ec2:RunInstances` on the wildcard
  instance ARN `arn:aws:ec2:<region>:<account>:instance/*`; other RunInstances
  resource types (AMI, subnet, security group, network interface, volume, key
  pair) are not modeled, so an allow scoped only to an AMI (without instance
  resources) does not confirm the chain. Instance profiles are modeled from the
  optional `instance_profiles` map: an existing profile for the role satisfies
  the profile requirement; when the key is present (including `{}` as emitted
  by `import`) and the role has no profile, the rule additionally requires
  `iam:CreateInstanceProfile` and `iam:AddRoleToInstanceProfile` on
  `arn:aws:iam::<account>:instance-profile/*`. Hand-written snapshots that omit
  the key keep the legacy assumption that a profile can be made available.
  Profile paths, multiple profiles per role, and limits on instances per role
  are not modeled. Like `PE-PASSROLE-LAMBDA`, only admin-equivalent target
  roles are reported (a passed non-privileged role is not chained) and
  self-PassRole (`P == R`) is skipped.
- `PE-UPDATE-FUNCTION-CODE`: functions are only known from the optional
  `functions` map in the snapshot (name → `{ "role": ..., "triggers": [...] }`);
  the probe uses the path-less function ARN
  `arn:aws:lambda:<region>:<account>:function:<name>` (versions, aliases,
  qualifiers and function URLs are not modeled). The chain requires
  `lambda:UpdateFunctionCode` on that ARN plus invocation: either the caller's
  `lambda:InvokeFunction` allow, or a non-empty `triggers` list on the function
  (which supplies a synthetic ALLOW invocation step; trigger names are not
  validated against real event sources). Without `triggers` in the snapshot the
  rule does not assume `lambda:InvokeFunction` (so update-only on an untracked
  triggered function is not flagged). Like the PassRole rules, only
  admin-equivalent execution roles are reported (a non-privileged function role
  is not turned into a graph edge) and the execution role must trust
  `lambda.amazonaws.com`; self (`P == R`) is skipped. When several functions
  share the same privileged execution role, one witness edge/finding per
  (caller, role) is reported in sorted function-name order.
- `PE-CREATE-ACCESS-KEY`: only IAM users can be targets of `iam:CreateAccessKey`,
  and only admin-equivalent target users are reported (taking over a
  non-privileged user is not turned into a graph edge, so chains through it are
  not found by this rule). Creating a key for the caller's own user is skipped.
  The snapshot does not model how many access keys a user already has (AWS
  allows two), so the rule assumes a free slot. Service-specific credentials
  are handled by `PE-CREATE-SERVICE-CREDENTIAL` (with the scope caveat noted
  above).
- `PE-CREATE-LOGIN-PROFILE` / `PE-UPDATE-LOGIN-PROFILE`: only IAM users can be
  targets, only admin-equivalent target users are reported (taking over a
  non-privileged user is not turned into a graph edge), and targeting the
  caller's own user is skipped. The rules enforce the API preconditions
  through the user's optional `login_profile` boolean (default `false`):
  `CreateLoginProfile` applies only when `login_profile` is `false` (otherwise
  AWS returns `EntityAlreadyExists`), and `UpdateLoginProfile` applies only when
  it is `true` (otherwise AWS returns `NoSuchEntity`). MFA devices, account
  password policy, `PasswordResetRequired`, and whether the target user's
  console login can actually complete are not modeled. When several admin
  users are valid targets, one edge/finding per target is reported in sorted
  order.
- No SCPs, session policies or resource-based policies beyond trust policies.
- No AWS credentials, no API calls, no exploitation.

## References and provenance

- Scenarios `099`–`104` transcribe techniques described in Hacking The Cloud,
  [AWS IAM Privilege Escalation Techniques](https://hackingthe.cloud/aws/exploitation/iam_privilege_escalation/)
  (accessed 2026-12-24). Each scenario README records the exact section anchor
  and the policy/ARN details used to adapt the technique to the snapshot
  format. That page cites Rhino Security Labs,
  [AWS IAM Privilege Escalation – Methods and Mitigation](https://rhinosecuritylabs.com/aws/aws-privilege-escalation-methods-mitigation/).
- All other scenarios are original synthetic snapshots authored for this
  corpus; their `expected.json` `provenance` is `original`, and a rationale is
  in each scenario README. Labels are frozen in `corpus/CHANGELOG.md`.
- Benchmark behavior is taken from installing and running Cloudsplaining
  0.9.1 and Principal Mapper 1.1.5 offline against deterministic conversions
  of the corpus snapshots (methods and raw output in `benchmark/`). AWS IAM
  Access Analyzer is a live-account service and was **not run**; it appears
  only in the qualitative trust/external-access comparison table in
  `benchmark/results.md`.

## Project layout

```
src/iam_pe/            package (runtime: standard library only)
  loader.py            snapshot parsing and validation
  matching.py          IAM wildcard matching
  evaluator.py         policy evaluation (ALLOW / DENY / UNKNOWN, boundaries, trust)
  conditions.py        condition evaluation (three-valued operators and modifiers)
  context.py           CLI condition-context parsing (--context / --context-file)
  trust.py             trust / external-exposure classification and report
  sanitize.py          deterministic snapshot/export pseudonymization
  diff.py              stable-ID comparison of two snapshots/exports
  chokepoints.py       step-enabler hitting set and chokepoint report section
  aws_import.py        offline AWS authorization-details export -> snapshot
  targets.py           admin-equivalent definition
  graph.py             edge types and BFS path search
  rules/               escalation rules (one module per rule family:
                       passrole_lambda.py, passrole_ec2.py, passrole_services.py,
                       assume_role.py, create_policy_version.py, attach_policy.py,
                       put_policy.py, add_user_to_group.py, update_trust_policy.py,
                       update_function_code.py, create_access_key.py,
                       create_service_specific_credential.py,
                       set_default_policy_version.py, login_profile.py,
                       modify_boundary.py)
  report.py            text / JSON / Markdown / Mermaid renderers
  analyzer.py          snapshot -> report pipeline
  cli.py               command-line interface
scripts/               large-snapshot generator and analyze measurement helper
corpus/                labeled offline scenarios (ground truth)
benchmark/             offline benchmark harness, raw outputs and results
docs/design.md         design, semantics, methodology, roadmap
docs/validation.md     CloudGoat validation protocol, result tables, measured performance
pyproject.toml         package metadata (version, MIT license, console script, URLs)
LICENSE                MIT license
CHANGELOG.md           package changelog
.github/workflows/     CI test workflow and build/check-only tag release workflow
tests/                 unit, CLI, packaging and corpus tests
```
