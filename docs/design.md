# Design

`iam-pe` is an offline, read-only analyzer for AWS IAM privilege escalation. It
takes a JSON snapshot of an account's IAM configuration (policies, roles, trust
policies) and reports confirmed escalation paths to admin-equivalent
permissions, with the evidence for every step.

This document describes what is implemented today and what is planned. Anything
not yet measured (e.g. behavior of other tools) is written as a question to
verify, not as a fact.

## Status

**Implemented so far:**

- twenty escalation rules — `PE-PASSROLE-LAMBDA`, `PE-PASSROLE-EC2`,
  `PE-PASSROLE-CLOUDFORMATION`, `PE-PASSROLE-GLUE`, `PE-PASSROLE-ECS`,
  `PE-PASSROLE-SAGEMAKER`, `PE-PASSROLE-DATA-PIPELINE`,
  `PE-UPDATE-FUNCTION-CODE`, `PE-CREATE-ACCESS-KEY`,
  `PE-CREATE-SERVICE-CREDENTIAL`, `PE-CREATE-LOGIN-PROFILE`,
  `PE-UPDATE-LOGIN-PROFILE`, `PE-ASSUME-ROLE`, `PE-CREATE-POLICY-VERSION`,
  `PE-SET-DEFAULT-POLICY-VERSION`, `PE-ATTACH-POLICY`, `PE-PUT-POLICY`,
  `PE-ADD-USER-TO-GROUP`, `PE-UPDATE-TRUST-POLICY` and
  `PE-MODIFY-PERMISSIONS-BOUNDARY` — run end-to-end:
  snapshot JSON → evaluator → rules → graph → multi-hop path search → report
  (text / JSON / Mermaid);
- a condition engine with three-valued logic: string/ARN/`Bool`/`Null`,
  numeric, date and IP operators, `ForAnyValue:` / `ForAllValues:` set
  operators and `...IfExists` modifiers, evaluated against an optional request
  context (`--context` / `--context-file` on the CLI);
- strict EC2 instance-profile modeling (`instance_profiles`), optional Lambda
  event triggers (`functions.<name>.triggers`), and real ARN support for
  managed policies;
- an offline importer (`import` / `convert`) that converts
  `aws iam get-account-authorization-details` JSON into a snapshot, with
  warnings for data the export does not contain;
- a separate `trust` command: per-role external-exposure classification of
  trust policies (text / JSON).

Planned (see [Roadmap](#roadmap)): more rules and modeling depth. The offline
benchmark against Cloudsplaining and PMapper is implemented and measured (see
[Benchmark methodology and measured results](#benchmark-methodology-and-measured-results)).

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

The loader resolves each user's `groups` list into `Principal.groups` (a tuple
of group names) in addition to merging the group's policies into
`Principal.group_policies`. Group membership is therefore known even for a
group that currently has no policies (used by `PE-ATTACH-POLICY` scenarios
029–037 and `PE-PUT-POLICY` scenarios 038–046). The loader also retains each
group's own policies in `Account.groups[<name>]` (`Group(name, policies)`, with
inline and managed policies keyed exactly as in `group_policies`), so a rule
can evaluate what joining a group would grant even when the group has no
members today (`PE-ADD-USER-TO-GROUP`, scenarios 047–054).

The snapshot may also include an optional `functions` object mapping a Lambda
function name to `{ "role": "<role name>", "triggers": ["<event source>", ...] }`.
The loader validates that `role` is a non-empty string naming a role present in
the snapshot, validates `triggers` as an optional list of non-empty strings,
computes the function ARN `arn:aws:lambda:<region>:<account>:function:<name>`
and stores `Account.functions[<name>]` as
`LambdaFunction(name, arn, role_id, triggers)` (used by
`PE-UPDATE-FUNCTION-CODE`, scenarios 077–088 and 147–148). Snapshots without
`functions` load with an empty mapping. A non-empty `triggers` tuple means an
existing event source invokes the function, supplying the invocation step
without the caller holding `lambda:InvokeFunction`.

Instance profiles are optional via `instance_profiles`, mapping a profile name
to a role name string or `{"role": "<role name>"}`. The loader expects the
referenced role to exist and stores `InstanceProfile(name, arn, role_id)` in
`Account.instance_profiles`, with
`Account.instance_profiles_present` recording whether the key was present at
all. When the key is present (even `{}`, as emitted by `import`),
`PE-PASSROLE-EC2` applies strict profile checks (a role without a profile
requires `iam:CreateInstanceProfile` + `iam:AddRoleToInstanceProfile`);
hand-written snapshots that omit the key keep the legacy assumption that a
profile can be made available (scenarios 144–146; scenario 102 carries an
explicit existing profile).

A `managed_policies` entry is normally a single policy document (shorthand for
default version `v1`). Since scenarios 105–114 it may instead be a version
wrapper:

```json
{
  "managed_policies": {
    "dev-policy": {
      "default_version": "v1",
      "versions": {
        "v1": { "Version": "2012-10-17", "Statement": [] },
        "v2": { "Version": "2012-10-17", "Statement": [] }
      }
    }
  }
}
```

The loader parses every version, keeps the default version's document as the
principal/group attachment used by the evaluator, and stores all versions in
`Account.managed_policies[<name>]` as `ManagedPolicy(name, default_version,
versions, arn)` (used by `PE-SET-DEFAULT-POLICY-VERSION`). A version wrapper
with a `Statement` key, an empty/non-object `versions`, a non-string
`default_version`, or a `default_version` absent from `versions` is rejected.

A version wrapper may also carry an optional `"arn"` string with the policy's
real ARN (for example produced by `import`). `PE-CREATE-POLICY-VERSION` and
`PE-SET-DEFAULT-POLICY-VERSION` use that ARN as the target resource when
present, otherwise `arn:aws:iam::<account-id>:policy/<name>`. When the real ARN
is an AWS-managed policy (partition account segment `aws`, e.g.
`arn:aws:iam::aws:policy/...`), both mutation rules skip the policy because the
AWS API does not allow creating versions of or setting default versions on AWS
managed policies.

A user object may include an optional boolean `login_profile` (default
`false`) recording whether the user already has a console login profile and
password. It is validated by the loader and stored as
`Principal.login_profile` (used by `PE-CREATE-LOGIN-PROFILE` and
`PE-UPDATE-LOGIN-PROFILE`, scenarios 115–125). Roles have no login profile and
always carry `login_profile=False`.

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

`conditions.py` supports these base operators:

| Operator | Semantics |
|----------|-----------|
| `StringEquals` / `StringNotEquals` | exact, case-sensitive string comparison |
| `StringLike` / `StringNotLike` | IAM wildcard match (`*`, `?`), case-sensitive |
| `ArnEquals` / `ArnLike` / `ArnNotEquals` / `ArnNotLike` | ARN matched as a single string; wildcards honoured (an ARN is matched as a whole, not per component) |
| `Bool` | `"true"` / `"false"`, case-insensitive |
| `Null` | presence check (`"true"` = key must be absent, `"false"` = key must be present) |
| `NumericEquals` / `NumericNotEquals` / `NumericLessThan` / `NumericLessThanEquals` / `NumericGreaterThan` / `NumericGreaterThanEquals` | decimal comparison of the request value against the policy threshold |
| `DateEquals` / `DateNotEquals` / `DateLessThan` / `DateLessThanEquals` / `DateGreaterThan` / `DateGreaterThanEquals` | date/time comparison; values may be ISO-8601 timestamps/dates or epoch seconds |
| `IpAddress` / `NotIpAddress` | IPv4/IPv6 address or CIDR containment |

Modifiers, combinable (e.g. `ForAllValues:StringLikeIfExists`):

- `ForAnyValue:` — at least one request-context value for the key satisfies the
  base operator.
- `ForAllValues:` — every request-context value satisfies the base operator
  (vacuously true for an empty value set).
- `...IfExists` — if the key is absent from the request the condition is true;
  otherwise the base operator applies normally.

Block semantics: operators and keys inside a `Condition` block are AND-combined;
multiple values for one key are OR-combined for positive operators and must all
fail to match for negated operators. Condition keys are matched
case-insensitively. Unsupported operators (e.g. `BinaryEquals`, or an
`IfExists` suffix on an unsupported base) and unparseable numeric/date/IP
values produce `UNKNOWN`.

- `ALLOW` requires every matching allow to be definite and no unresolved deny.
- If a request would be allowed but some matching statement (allow or deny)
  depends on an unresolved condition, the result is `UNKNOWN`.
- `UNKNOWN` steps never create confirmed findings. A chain whose steps are all
  `ALLOW` or `UNKNOWN` (and none `DENY`) is reported under `unconfirmed` for
  manual review.
- A statement whose condition evaluates to `FALSE` does not match.
- **Request context:** `analyze_account(account, context=...)`, `run_rules` and
  every rule `evaluate(account, context=...)` accept an optional mapping from
  condition key to a scalar or list of scalars. `context=None` / `{}` is the
  legacy empty context. Keys not supplied are unknown to the evaluator.
- **Missing context key:** by default a key absent from the supplied context
  means "the request value is unknown" → `UNKNOWN` (unless another AND-combined
  condition is already `FALSE`, which wins). `...IfExists` with a
  possibly-absent key stays `UNKNOWN` in partial context. `Null` checks
  presence; with partial context an absent key is `UNKNOWN` unless `IfExists`
  applies.
- `evaluate_condition(..., missing_is_false=True)` is available when the
  context is a complete description of a hypothetical request: then an absent
  key means the key is absent from the request → condition `FALSE`, except
  `Null` (checks presence), `...IfExists` (TRUE), and `ForAllValues:`
  (vacuously TRUE over the empty set); `ForAnyValue:` over an absent/empty set
  is `FALSE`. The escalation rules use partial-context semantics (default).
- **CLI context:** `analyze --context KEY=VALUE` (repeatable; repeating the same
  key builds a list) and `--context-file path.json` (JSON object mapping keys to
  a scalar or a non-empty array of scalars). `--context` overrides file keys.
  Invalid values exit with code 1 and an `error:` message. When the supplied
  context is non-empty the JSON report carries a sorted `context` object
  (omitted otherwise for backward compatibility). The `trust` command's
  structural classifier does not take a context.

## Definitions

**Admin-equivalent (slice definition):** a principal whose effective identity
policies (including any permission boundary) allow the wildcard action `*` on
the wildcard resource `*`. The probe runs through the same evaluator, so an
explicit deny or a boundary blocks it. This is a narrow definition: a principal
that can reach full control through other actions without being allowed `*` on
`*` is not "privileged" here (except through rules that emit a path to
`admin-equivalent`).

**Virtual target `admin-equivalent`:** some findings are self-escalations — the
source principal itself gains admin-equivalent permissions by changing policy
(no second principal is involved). Such edges point to the virtual terminal
node `admin-equivalent` (`targets.ADMIN_EQUIVALENT`). It is not a principal ID
and cannot collide with `user:...` / `role:...`. Escalation path search treats
it as a terminal target alongside currently privileged principals
(`targets.escalation_targets(account) = privileged_ids(account) | {"admin-equivalent"}`).
In a report, `target: "admin-equivalent"` and a `path` ending in
`admin-equivalent` mean "the source principal reaches admin-equivalent
permissions". Because it is an ordinary node for `find_paths`, chains compose:
if `Q` can assume `R` and `R` can self-escalate, the path is
`Q -> R -> admin-equivalent`.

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

## Rule: `PE-PASSROLE-EC2`

"PassRole to a privileged role via EC2."

For every principal `P` and every role `R` (`P != R`), the rule checks:

| # | Precondition | Checked with |
|---|--------------|--------------|
| 0 | `R` is admin-equivalent | `targets.is_privileged(R)` |
| 1 | `P` may pass `R` | `evaluate(P, "iam:PassRole", R.arn)` |
| 2 | `P` may launch instances | `evaluate(P, "ec2:RunInstances", "arn:aws:ec2:<region>:<account>:instance/*")` |
| 3 | `R` trusts `ec2.amazonaws.com` | `service_can_assume(R, "ec2.amazonaws.com")` |
| 4 | Instance profile is available | if `R` has a profile in `instance_profiles`: satisfied and the PassRole description names it; else if `instance_profiles` is present: `evaluate(P, "iam:CreateInstanceProfile", "arn:aws:iam::<account>:instance-profile/*")` and `evaluate(P, "iam:AddRoleToInstanceProfile", <same>)`; else (key omitted, legacy snapshots): treated as assumed |

- All steps `ALLOW` → confirmed edge `P → R` with every step's evidence
  (scenario 066 with `ec2:RunInstances` on `*`, scenario 067 scoped to
  `instance/*`, scenario 074 with a role caller; strict profile scenarios 144
  existing profile, 145 create-profile steps; scenario 102 carries an explicit
  existing `ec2-admin-profile` so the original policy still confirms).
- Any step `DENY` → no edge and no unconfirmed entry (scenarios 068–071, 073,
  075; strict profile scenario 146 missing profile + missing create/add
  permissions).
- No `DENY` but at least one `UNKNOWN` → unconfirmed edge (scenario 072 for a
  conditional `iam:PassRole`; the unit tests also cover a conditional trust
  policy statement and an `iam:PassedToService` condition, which stays
  `UNKNOWN` unless a matching context value is supplied).
- The launch step probes the wildcard instance ARN
  `arn:aws:ec2:<region>:<account>:instance/*`. An `ec2:RunInstances` allow
  scoped only to an AMI resource does not match (scenario 073), which agrees
  with AWS requiring permission on instance resources as well as the AMI.
- Like `PE-PASSROLE-LAMBDA`, only admin-equivalent target roles are reported
  (scenario 076) and self-PassRole (`P == R`) is skipped.

Remediation text for findings: scope `iam:PassRole` to specific role ARNs the
principal actually needs, do not grant it on roles with broader permissions,
consider the `iam:PassedToService` condition key for `ec2.amazonaws.com`, and
restrict `ec2:RunInstances` (plus `iam:CreateInstanceProfile` /
`iam:AddRoleToInstanceProfile` when profiles are tracked).

### Known limitations of this rule

- Instance profiles are tracked only as a name → role mapping from the optional
  `instance_profiles` object; profile paths, multiple profiles per role,
  profile state and service-level limits are not modeled. Hand-written
  snapshots that omit the key keep the legacy assumption that a profile can be
  made available, so they do not require `iam:CreateInstanceProfile` /
  `iam:AddRoleToInstanceProfile`; imported snapshots always include the key
  (possibly `{}`) and therefore apply strict checks.
- Only the instance resource type of `ec2:RunInstances` is probed. Other
  request resources (AMI, subnet, security group, network interface, volume,
  key pair) are not modeled, so a policy scoped only to an AMI is not a
  confirmation even if other permissions are unrestricted.
- Only admin-equivalent target roles are reported; a passed non-privileged role
  is not turned into a graph edge, so chains through it are not discovered by
  this rule (same limitation as `PE-PASSROLE-LAMBDA`).
- Only the `ec2.amazonaws.com` service principal is considered, and self-PassRole
  is skipped.

## Rules: PassRole service chains

`PE-PASSROLE-CLOUDFORMATION`, `PE-PASSROLE-GLUE`, `PE-PASSROLE-ECS`,
`PE-PASSROLE-SAGEMAKER` and `PE-PASSROLE-DATA-PIPELINE` extend the PassRole
pattern to services that execute attacker-supplied work (stacks, jobs, task
definitions, notebook instances, pipelines) with a passed execution role.

For every principal `P` and every role `R` (`P != R`) that is admin-equivalent,
each rule checks:

1. `P` may call `iam:PassRole` on `R.arn`;
2. `P` may call every service action listed below on the service's account /
   region wildcard resource;
3. `R`'s trust policy lets the service principal assume `R`
   (`service_can_assume`).

| Rule | Service principal | Required service actions (resource) | Scenario |
|------|-------------------|-------------------------------------|----------|
| `PE-PASSROLE-CLOUDFORMATION` | `cloudformation.amazonaws.com` | `cloudformation:CreateStack` on `arn:aws:cloudformation:<region>:<account>:stack/*` | 133–135 |
| `PE-PASSROLE-GLUE` | `glue.amazonaws.com` | `glue:CreateJob`, `glue:StartJobRun` on `arn:aws:glue:<region>:<account>:job/*` | 136–137 |
| `PE-PASSROLE-ECS` | `ecs-tasks.amazonaws.com` | `ecs:RegisterTaskDefinition`, `ecs:RunTask` on `arn:aws:ecs:<region>:<account>:task-definition/*` | 138–139 |
| `PE-PASSROLE-SAGEMAKER` | `sagemaker.amazonaws.com` | `sagemaker:CreateNotebookInstance`, `sagemaker:CreatePresignedNotebookInstanceUrl` on `arn:aws:sagemaker:<region>:<account>:notebook-instance/*` | 140–141 |
| `PE-PASSROLE-DATA-PIPELINE` | `datapipeline.amazonaws.com` | `datapipeline:CreatePipeline`, `datapipeline:PutPipelineDefinition`, `datapipeline:ActivatePipeline` on `arn:aws:datapipeline:<region>:<account>:pipeline/*` | 142–143 |

- A definite `DENY` in any step disqualifies the candidate; no `DENY` with at
  least one `UNKNOWN` step yields an unconfirmed edge (scenario 139 for a
  conditional ECS permission); all `ALLOW` yields a confirmed edge `P -> R`.
- Like `PE-PASSROLE-LAMBDA` / `PE-PASSROLE-EC2`, only admin-equivalent target
  roles are reported and self-PassRole (`P == R`) is skipped.

### Known limitations of these rules

- Existing service resources (stacks, jobs, task definitions, notebook
  instances, pipelines) are not modeled; the rules check only the
  work-creation actions on wildcard service resources. Policies scoped to named
  resources or using different but equivalent service actions are not matched.
- ECS requires `ecs:RegisterTaskDefinition` because existing task definitions
  are not modeled; SageMaker requires both creation and presigned-URL
  generation because the URL is how code is run in the notebook.
- CloudFormation `UpdateStack` / change-set execution, Glue existing job runs,
  ECS `StartTask`, SageMaker lifecycle configurations and Data Pipeline
  existing pipelines are not modeled as alternate paths.
- Other service-specific IAM conditions (for example
  `iam:PassedToService`) are evaluated by the condition engine; without context
  values they stay `UNKNOWN` → unconfirmed.

## Rule: `PE-UPDATE-FUNCTION-CODE`

"Update a Lambda function's code to run with a privileged role."

For every principal `P` (user or role), every role `R` with `R != P` that is
admin-equivalent and is the execution role of at least one function in
`Account.functions`, and every such function `F` (sorted by name):

| # | Precondition | Checked with |
|---|--------------|--------------|
| 1 | `P` may replace `F`'s code | `evaluate(P, "lambda:UpdateFunctionCode", F.arn)` |
| 2 | `F` is invoked: caller may invoke it, or it has an existing trigger | if `F.triggers` is non-empty: synthetic `Decision(ALLOW, "existing trigger(s) invoke the function: ...")` (no evidence); otherwise `evaluate(P, "lambda:InvokeFunction", F.arn)` |
| 3 | `R` trusts `lambda.amazonaws.com` | `service_can_assume(R, "lambda.amazonaws.com")` |

- All steps `ALLOW` → confirmed edge `P -> R` with every step's evidence
  (scenario 077 exact ARN, scenario 078 wildcard function ARN, scenario 085
  role caller; scenario 147 triggered function without caller
  `lambda:InvokeFunction`, where step 2 is the synthetic trigger ALLOW).
- Any step `DENY` → that function is disqualified for the pair (scenarios 079,
  080, 081, 084, 086, 087; scenario 148 explicit deny on update of a triggered
  function).
- If no function yields a confirmed chain, the first function in sorted name
  order with no `DENY` but at least one `UNKNOWN` step is reported as an
  unconfirmed edge `P -> R` (scenario 082 for a conditional update; scenario
  088 for a conditional `lambda.amazonaws.com` trust statement).
- One witness per `(P, R)` pair: candidates are functions backed by the same
  role in sorted name order; the first confirmed one wins, otherwise the first
  unconfirmed one. A denied earlier function does not block a later allowed one
  (unit test).
- Like the PassRole rules, only admin-equivalent execution roles are reported
  (scenario 083) and self (`P == R`) is skipped.

Remediation text for findings: restrict `lambda:UpdateFunctionCode` and
`lambda:InvokeFunction` to function maintainers, keep deployment permissions
separate from execution roles, and avoid admin-equivalent roles on functions
whose code less-privileged principals can change.

### Known limitations of this rule

- Functions exist only in the snapshot's optional `functions` map; the function
  ARN is the path-less `arn:aws:lambda:<region>:<account>:function:<name>`.
  Versions, aliases, qualifiers and function URLs are not modeled.
- Triggers are represented only by an optional `triggers` list of names on
  the function entry. When it is non-empty, the rule assumes the trigger will
  invoke the replaced code (synthetic ALLOW step, empty evidence) and does not
  require `lambda:InvokeFunction`; trigger names are not validated against real
  event sources, and permissions/state of the trigger itself are not modeled.
  When `triggers` is absent or empty and the caller lacks
  `lambda:InvokeFunction`, the update-only principal is not flagged (scenario
  079: a function with no known trigger).
- Only admin-equivalent execution roles are reported; a non-privileged function
  role is not turned into a graph edge, so chains through it are not found by
  this rule.
- The execution role must trust `lambda.amazonaws.com`; a conditional trust
  statement makes the chain unconfirmed.
- Self (`P == R`) is skipped, and when several functions share the same
  privileged role only one witness edge/finding per `(caller, role)` is
  reported.

## Rule: `PE-CREATE-ACCESS-KEY`

"Create an access key for an admin-equivalent user."

For every principal `P` (user or role) and every IAM user `U` with `U != P`
that is admin-equivalent (sorted by principal ID):

| # | Precondition | Checked with |
|---|--------------|--------------|
| 1 | `P` may create an access key for `U` | `evaluate(P, "iam:CreateAccessKey", U.arn)` |
| 2 | The created key acts as an admin-equivalent user | `evaluate(U, "*", "*")` on `U`'s identity policies |

- `ALLOW` on both steps → confirmed edge `P -> user:U` (scenario 089 exact ARN,
  scenario 090 wildcard user ARN, scenario 095 role caller, scenario 097
  multi-hop through `PE-ASSUME-ROLE`, scenario 098 one finding per admin user).
- Step 1 `DENY` → candidate dropped (scenarios 092, 096).
- No `DENY` with step 1 `UNKNOWN` → unconfirmed edge (scenario 093).
- Self (`P == U`) and non-admin target users are skipped (scenarios 091, 094).
- Because `iam:CreateAccessKey` is evaluated per concrete target user ARN, a
  wildcard action/resource expands to one edge per admin-equivalent user.
  Already-privileged callers may produce rule edges (like the other rules), but
  the graph only reports paths whose source is not already privileged.

### Known limitations of this rule

- Only admin-equivalent target users are reported; taking over a
  non-privileged user is not turned into a graph edge.
- The snapshot does not model how many access keys a user already holds (AWS
  allows two); the rule assumes a free slot, like the five-version assumption
  for `PE-CREATE-POLICY-VERSION`.
- Console credentials are handled by `PE-CREATE-LOGIN-PROFILE` /
  `PE-UPDATE-LOGIN-PROFILE`; service-specific credentials are handled by
  `PE-CREATE-SERVICE-CREDENTIAL`.

## Rule: `PE-CREATE-SERVICE-CREDENTIAL`

"Create a service-specific credential for an admin-equivalent user."

`iam:CreateServiceSpecificCredential` generates a username/password pair
scoped to one AWS service (for example CodeCommit Git credentials) for an IAM
user and returns the password to the caller at creation time. The rule follows
the same credential-takeover model as `PE-CREATE-ACCESS-KEY`: for every
principal `P` and every admin-equivalent IAM user `U` with `P != U`:

| # | Precondition | Checked with |
|---|--------------|--------------|
| 1 | `P` may create a service-specific credential for `U` | `evaluate(P, "iam:CreateServiceSpecificCredential", U.arn)` |
| 2 | The resulting credential acts as `U` (admin probe) | `evaluate(U, "*", "*")` on `U`'s identity policies |

- `ALLOW` on both steps → confirmed edge `P -> user:U` (scenario 126); no
  `DENY` with step 1 `UNKNOWN` → unconfirmed edge (scenario 127); explicit
  `DENY` drops the candidate (scenario 128).
- Self (`P == U`), non-admin targets, and targets blocked by a boundary are
  handled exactly like `PE-CREATE-ACCESS-KEY` (the admin probe runs through
  the evaluator).

### Known limitations of this rule

- Real service-specific credentials are scoped to the requested service (the
  credential gives the target user's permissions for that service, not full IAM
  administrator access). The snapshot does not model the requested service name
  or existing service-specific credentials; the rule reports takeover of an
  admin-equivalent target and the finding step description states that the
  credential is scoped to the requested service.
- Like `PE-CREATE-ACCESS-KEY`, only admin-equivalent target users are reported
  and targeting the caller's own user is skipped.

## Rules: `PE-CREATE-LOGIN-PROFILE` and `PE-UPDATE-LOGIN-PROFILE`

"Create or reset a console login profile for an admin-equivalent user."

`iam:CreateLoginProfile` sets a console password for an IAM user that has no
login profile (otherwise AWS returns `EntityAlreadyExists`);
`iam:UpdateLoginProfile` changes the password of an existing login profile
(otherwise AWS returns `NoSuchEntity`). Either action on another admin user's
ARN lets the caller sign in to the AWS console as that user.

| Rule ID | Action | Target precondition |
|---------|--------|---------------------|
| `PE-CREATE-LOGIN-PROFILE` | `iam:CreateLoginProfile` | `U.login_profile` is `False` |
| `PE-UPDATE-LOGIN-PROFILE` | `iam:UpdateLoginProfile` | `U.login_profile` is `True` |

For every principal `P` (user or role) and every IAM user `U` with `P != U`
(sorted by principal ID) that satisfies the target precondition and is
admin-equivalent (`is_privileged(account, U)`):

| # | Precondition | Checked with |
|---|--------------|--------------|
| 1 | `P` may call the action on `U` | `evaluate(P, "<action>", U.arn)` |
| 2 | The resulting console credentials act as an admin-equivalent user | `evaluate(U, "*", "*")` on `U`'s identity policies (including boundary/deny) |

- `ALLOW` on both steps → confirmed edge `P -> user:U` (scenarios 115, 118,
  123; role caller and multi-hop through `PE-ASSUME-ROLE` in scenario 116).
- Step 1 `DENY` → candidate dropped (explicit deny 120, caller boundary 124).
- No `DENY` with step 1 `UNKNOWN` → unconfirmed edge (scenario 121).
- Self (`P == U`), non-admin target users (scenario 122), targets whose admin
  status is capped by a permission boundary (scenario 125), and targets for
  which the login-profile precondition does not hold (scenarios 117, 119) are
  skipped.
- Both actions are evaluated per concrete target user ARN, so a wildcard
  action/resource expands to one edge per eligible admin-equivalent user
  (scenario 123). Already-privileged callers may produce rule edges, but the
  graph only reports paths whose source is not already privileged.

### Known limitations of these rules

- Only admin-equivalent target users are reported; taking over a
  non-privileged user's console credentials is not turned into a graph edge.
- Login-profile existence is a boolean in the snapshot; MFA devices, account
  password policy, `PasswordResetRequired`, service-specific credentials and
  whether the console login can actually complete are not modeled.
- The API preconditions (absent vs. present profile) are enforced from the
  snapshot boolean; if the snapshot is stale, the rule's result reflects the
  snapshot rather than live IAM state.
- Targeting the caller's own user is skipped.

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
  account can assume this role?") is not an edge; that is the separate `trust`
  analysis below.
- Trust and identity conditions are evaluated against the supplied context
  (`--context` / `--context-file`), which is empty by default. Without a
  matching context value a conditional trust statement whose keys are supported
  yields `UNKNOWN` → unconfirmed chains; with the needed context keys the
  assumption can become confirmed. Rules do not synthesize caller context from
  the action itself (for example `aws:PrincipalArn` or `aws:PrincipalAccount`
  are not auto-filled), so the caller must supply those keys explicitly.
- `NotPrincipal`, `Federated` and `CanonicalUser` principals are not modeled.

## Rule: `PE-CREATE-POLICY-VERSION`

"Create a new default version of a customer managed policy to gain admin."

`iam:CreatePolicyVersion` creates a new version of a customer managed policy;
with `SetAsDefault` the new version becomes the operative document for every
principal the policy is attached to (AWS IAM API reference for
`CreatePolicyVersion`). The API call is authorized by `iam:CreatePolicyVersion`
on the policy ARN.

For every principal `P` (user or role) and every customer managed policy `M`
referenced in the snapshot (sorted by name):

| # | Precondition | Checked with |
|---|--------------|--------------|
| 1 | `P` may create a policy version on `M` | `evaluate(P, "iam:CreatePolicyVersion", "arn:aws:iam::<account>:policy/<name>")` |
| 2a | `M` is attached to `P` directly (`P.managed_policies`) or through a group `P` belongs to (managed document in `P.group_policies`), **or** | attachment lookup on the loaded model |
| 2b | `M` is attached to a role `R` (`R != P`) that `P` may assume | `evaluate(P, "sts:AssumeRole", R.arn)` and `principal_can_assume(account, R, P)` |
| 3 | After `M` is replaced by `Allow * on *`, the affected principal becomes admin-equivalent | `evaluate(account, <principal with M overridden>, "*", "*")` |

- A definite `DENY` in any step disqualifies the candidate.
- `M` is overridden in a copy of the principal (`dataclasses.replace`): every
  direct entry and every group-attached entry whose policy name matches is
  replaced by a synthetic `PolicyDocument` named
  `managed:<name> (new default version)` containing one `Allow * on *`
  statement (`Sid: NewAdminVersion`). The probe runs through the same
  evaluator, so permission boundaries and explicit denies in other policies
  still apply, and the report evidence names the synthetic document.
- 2a produces a two-step edge: (1) `iam:CreatePolicyVersion` on `M`'s ARN,
  (2) `*` on `*` — the post-modification admin probe (with evidence from the
  synthetic document and any blocking policies).
- 2b produces a four-step edge: (1) `iam:CreatePolicyVersion` on `M`'s ARN,
  (2) `*` on `*` for `R` with `M` overridden, (3) identity allow for
  `sts:AssumeRole` on `R`, (4) trust allow for `P` on `R`.
- All steps `ALLOW` → confirmed edge `P → admin-equivalent`; no `DENY` but at
  least one `UNKNOWN` → unconfirmed edge.
- One witness per source principal per rule: candidates are generated in sorted
  policy order (self-escalation before assumable roles, roles by ID). The first
  confirmed candidate is emitted; otherwise the first unconfirmed candidate.

Chains: `PE-ASSUME-ROLE` emits edges for every role, so if `P`'s role-attached
policy is exploitable only by a role `R` (2a for `R`), `R → admin-equivalent` is
emitted and any principal that can assume `R` inherits the chain
(`Q → R → admin-equivalent`, scenario 027).

### Known limitations of this rule

- `iam:SetDefaultPolicyVersion` is handled separately by
  `PE-SET-DEFAULT-POLICY-VERSION` when the snapshot includes managed-policy
  version history. A single-document policy entry has only one `v1` version, so
  older permissive versions are invisible unless represented with the version
  wrapper.
- The rule assumes a free policy-version slot exists (AWS allows five versions
  per managed policy; `iam:DeletePolicyVersion` is not modeled).
- Modifying a policy attached only to a different user (or another principal
  the caller cannot assume) is not reported as the caller's escalation: it can
  make that identity admin-equivalent, but does not give the caller
  admin-equivalent permissions by itself.
- Inline policies cannot be modified via `CreatePolicyVersion`; only managed
  policies are candidates.
- Policy ARNs use the policy's explicit `arn` when the snapshot entry carries
  one (for example an imported policy); otherwise the path-less form
  `arn:aws:iam::<account-id>:policy/<name>` is derived and paths in managed
  policy ARNs are not represented. AWS-managed policies (ARN account segment
  `aws`) are skipped because the AWS API does not allow mutating them.
- When several policies are exploitable for the same source, only one witness
  edge/finding is reported.

## Rule: `PE-SET-DEFAULT-POLICY-VERSION`

"Switch a managed policy's default version to activate an existing admin version."

`iam:SetDefaultPolicyVersion` switches which existing version of a customer
managed policy is the operative document for every principal the policy is
attached to. It does not create or edit a document, so it is an escalation only
when the snapshot's version history already contains a non-default version that
makes an affected principal admin-equivalent. The API call is authorized by
`iam:SetDefaultPolicyVersion` on the policy ARN.

For every principal `P` (user or role), every customer managed policy `M` with
non-default versions (sorted by name), and every non-default version `V`
(sorted by version ID):

| # | Precondition | Checked with |
|---|--------------|--------------|
| 1 | `P` may switch `M`'s default version | `evaluate(P, "iam:SetDefaultPolicyVersion", "arn:aws:iam::<account>:policy/<name>")` |
| 2a | `M` is attached to `P` directly (`P.managed_policies`) or through a group `P` belongs to (managed document in `P.group_policies`), **or** | attachment lookup on the loaded model |
| 2b | `M` is attached to a role `R` (`R != P`) that `P` may assume | `evaluate(P, "sts:AssumeRole", R.arn)` and `principal_can_assume(account, R, P)` |
| 3 | After defaulting to `V`, the affected principal becomes admin-equivalent | `evaluate(account, <principal with every attachment of M replaced by V>, "*", "*")` |

- A definite `DENY` in any step disqualifies the candidate. If the post-switch
  probe is `DENY` (for example the only non-default version is not admin, or a
  permission boundary blocks the result), there is no edge and no unconfirmed
  entry.
- `V`'s parsed document is used directly in the post-switch probe
  (`dataclasses.replace` on a copy of the principal's managed/group policies):
  no synthetic admin document is created. Evidence names the policy as
  `managed:<name>` and carries the statements of version `V`.
- 2a produces a two-step edge: (1) `iam:SetDefaultPolicyVersion` on `M`'s ARN,
  (2) `*` on `*` — the post-switch admin probe. 2b produces a four-step edge:
  (1) `iam:SetDefaultPolicyVersion` on `M`'s ARN, (2) `*` on `*` for `R`
  after the switch, (3) identity allow for `sts:AssumeRole` on `R`,
  (4) trust allow for `P` on `R`.
- All steps `ALLOW` — confirmed edge `P -> admin-equivalent`; no `DENY` but at
  least one `UNKNOWN` — unconfirmed edge.
- One witness per source principal per rule: candidates are generated in sorted
  policy/version order (self-escalation before assumable roles, roles by ID).
  The first confirmed candidate is emitted; otherwise the first unconfirmed
  candidate.

Chains compose through `PE-ASSUME-ROLE`: if a role `R` has an attached policy
with an exploitable non-default version and `R` itself may call
`SetDefaultPolicyVersion`, `R -> admin-equivalent` is emitted and any principal
that can assume `R` inherits the chain (`Q -> R -> admin-equivalent`, scenario
113).

### Known limitations of this rule

- Only existing non-default versions represented in the snapshot are considered;
  creating a new admin version is `PE-CREATE-POLICY-VERSION`, not this rule.
- The single-document managed-policy form is shorthand for one `v1` version, so
  a policy with no version wrapper has no non-default versions to activate.
- The AWS limit of five versions per managed policy and
  `iam:DeletePolicyVersion` are not modeled.
- Modifying (switching) a policy attached only to a different user without a
  way to assume that user is not reported as the caller's escalation.
- Policy ARNs use the policy's explicit `arn` when present, otherwise the
  path-less form `arn:aws:iam::<account-id>:policy/<name>`; paths in managed
  policy ARNs are not represented unless an explicit `arn` is supplied.
  AWS-managed policies (ARN account segment `aws`) are skipped.
- When several (policy, version) pairs are exploitable for the same source, only
  one witness edge/finding is reported.

## Rule: `PE-ATTACH-POLICY`

"Attach AdministratorAccess to yourself, your group, or a role you can assume."

`iam:AttachUserPolicy`, `iam:AttachGroupPolicy` and `iam:AttachRolePolicy`
attach a managed policy to a user, group or role. The AWS managed policy
`arn:aws:iam::aws:policy/AdministratorAccess` allows `*` on `*`, so a principal
that may attach managed policies to an identity it can use gains
admin-equivalent permissions. The resource checked by IAM for these actions is
the target user, group or role ARN (the attached policy ARN is a request
parameter, not a resource).

For every principal `P` (user or role), candidates in this order:

| # | Candidate | Attach decision | Affected principal / post-attach probe |
|---|-----------|-----------------|----------------------------------------|
| 1 | `P` is a user; `iam:AttachUserPolicy` on `P.arn` | `evaluate(P, "iam:AttachUserPolicy", "arn:aws:iam::<acct>:user/<name>")` | copy of `P` with `AdministratorAccess` added to `managed_policies`; probe `*` on `*` |
| 2 | `P` is a user and member of group `G` (`P.groups`, sorted); `iam:AttachGroupPolicy` on `arn:aws:iam::<acct>:group/<G>` | `evaluate(P, "iam:AttachGroupPolicy", group ARN)` | copy of `P` with `AdministratorAccess` added to `group_policies` under `group:<G>:<ADMINISTRATOR_ACCESS_ARN>`; probe `*` on `*` |
| 3 | `iam:AttachRolePolicy` on role `R` with `R == P` (role self-attach) | `evaluate(P, "iam:AttachRolePolicy", R.arn)` | copy of `R` with `AdministratorAccess` added to `managed_policies`; probe `*` on `*` |
| 4 | `iam:AttachRolePolicy` on another role `R`, and `P` may assume `R` | `evaluate(P, "iam:AttachRolePolicy", R.arn)` + `evaluate(P, "sts:AssumeRole", R.arn)` + `principal_can_assume(account, R, P)` | copy of `R` with `AdministratorAccess` added; probe `*` on `*` for `R` |

- The synthetic attached document is parsed once as
  `attached:AdministratorAccess` (`Sid: AdministratorAccess`, `Allow * on *`)
  and keyed by `ADMINISTRATOR_ACCESS_ARN` in `managed_policies` (or
  `group:<G>:<ADMINISTRATOR_ACCESS_ARN>` in `group_policies`), so it does not
  overwrite a snapshot policy of the same name. Report evidence names it
  `attached:AdministratorAccess`.
- A definite `DENY` in any step disqualifies the candidate. The post-attach
  probe runs through the same evaluator, so permission boundaries and explicit
  denies in other policies still block admin-equivalence (scenarios 034 and the
  role-boundary unit test).
- Roles are probed once per snapshot: for each role not already admin-equivalent
  the post-attach probe is computed; a `DENY` excludes the role from candidates.
  Roles that are **already** admin-equivalent are skipped entirely: attaching
  `AdministratorAccess` adds nothing, and assuming them is already reported by
  `PE-ASSUME-ROLE` (scenario 037).
- Steps per candidate: (1) attach call, (2) post-attach `*` on `*` probe; role
  assumption candidates add (3) identity allow for `sts:AssumeRole`,
  (4) trust allow. All `ALLOW` → confirmed edge `P → admin-equivalent`; no
  `DENY` but at least one `UNKNOWN` → unconfirmed edge (scenario 035).
- One witness per source principal: candidates are generated in the order
  above; the first confirmed candidate is emitted, otherwise the first
  unconfirmed one.

Chains compose through `PE-ASSUME-ROLE` exactly as with `PE-CREATE-POLICY-VERSION`:
a role can self-attach via `AttachRolePolicy` on its own ARN and emit
`R → admin-equivalent`, and a principal that can assume `R` inherits the chain.

### Known limitations of this rule

- Only the three `Attach*Policy` actions are modeled, each on its respective
  resource ARN (user / group / role). `iam:PutUserPolicy`,
  `iam:PutGroupPolicy` and `iam:PutRolePolicy` (inline policies) are handled
  by `PE-PUT-POLICY`; permissions-boundary changes
  (`iam:PutUserPermissionsBoundary`, `iam:PutRolePermissionsBoundary`,
  `iam:Delete*PermissionsBoundary`) are handled by
  `PE-MODIFY-PERMISSIONS-BOUNDARY`.
- The attached policy is fixed to the AWS managed `AdministratorAccess`
  document; any other admin-granting managed policy is the same capability, so
  this is a sufficient witness and not a restriction on the attack.
- Attaching a policy to another user, or to a group the caller is not a member
  of, is not reported as the caller's escalation (it grants admin to a different
  identity and gives the caller nothing unless the caller can act as that
  identity, which the model does not allow for users).
- Policy ARNs use the path-less form `arn:aws:iam::<account-id>:<user|group|role>/<name>`;
  paths in ARNs are not represented in the snapshot schema.
- When several candidates are exploitable for the same source, only one witness
  edge/finding is reported.

## Rule: `PE-PUT-POLICY`

"Write an inline admin policy on yourself, your group, or a role you can assume."

`iam:PutUserPolicy`, `iam:PutGroupPolicy` and `iam:PutRolePolicy` write an
inline policy document directly onto a user, group or role. The resource checked
by IAM for these actions is the target user, group or role ARN (the policy name
and document are request parameters, not resources).

For every principal `P` (user or role), candidates in this order:

| # | Candidate | Write decision | Affected principal / post-write probe |
|---|-----------|----------------|---------------------------------------|
| 1 | `P` is a user; `iam:PutUserPolicy` on `P.arn` | `evaluate(P, "iam:PutUserPolicy", "arn:aws:iam::<acct>:user/<name>")` | copy of `P` with `inline:AdministratorAccess` added to `inline_policies`; probe `*` on `*` |
| 2 | `P` is a user and member of group `G` (`P.groups`, sorted); `iam:PutGroupPolicy` on `arn:aws:iam::<acct>:group/<G>` | `evaluate(P, "iam:PutGroupPolicy", group ARN)` | copy of `P` with `inline:AdministratorAccess` added to `group_policies` under `group:<G>:put:AdministratorAccess`; probe `*` on `*` |
| 3 | `iam:PutRolePolicy` on role `R` with `R == P` (role self-write) | `evaluate(P, "iam:PutRolePolicy", R.arn)` | copy of `R` with `inline:AdministratorAccess` added to `inline_policies`; probe `*` on `*` |
| 4 | `iam:PutRolePolicy` on another role `R`, and `P` may assume `R` | `evaluate(P, "iam:PutRolePolicy", R.arn)` + `evaluate(P, "sts:AssumeRole", R.arn)` + `principal_can_assume(account, R, P)` | copy of `R` with `inline:AdministratorAccess` added; probe `*` on `*` for `R` |

- The synthetic inline document is parsed once as `inline:AdministratorAccess`
  (`Sid: AdministratorAccess`, `Allow * on *`) and stored under the key
  `put:AdministratorAccess` (or `group:<G>:put:AdministratorAccess` in
  `group_policies`), so it does not overwrite a snapshot policy of the same name.
  Report evidence names it `inline:AdministratorAccess`.
- A definite `DENY` in any step disqualifies the candidate. The post-write probe
  runs through the same evaluator, so permission boundaries and explicit denies
  in other policies still block admin-equivalence (scenario 044 and the
  role-boundary unit test).
- Roles are probed once per snapshot; roles that are already admin-equivalent
  are skipped (writing another admin policy adds nothing; assuming them is
  `PE-ASSUME-ROLE`'s finding).
- Steps per candidate: (1) write call, (2) post-write `*` on `*` probe; role
  assumption candidates add (3) identity allow for `sts:AssumeRole`, (4) trust
  allow. All `ALLOW` → confirmed edge `P → admin-equivalent`; no `DENY` but at
  least one `UNKNOWN` → unconfirmed edge (scenario 045).
- One witness per source principal: candidates are generated in the order
  above; the first confirmed candidate is emitted, otherwise the first
  unconfirmed one.

Chains compose through `PE-ASSUME-ROLE`: a role can self-write via
`PutRolePolicy` on its own ARN and emit `R → admin-equivalent`, and a principal
that can assume `R` inherits the chain.

### Known limitations of this rule

- Only the three `Put*Policy` actions are modeled, each on its respective
  resource ARN (user / group / role). Permissions-boundary changes
  (`iam:PutUserPermissionsBoundary`, `iam:PutRolePermissionsBoundary`,
  `iam:Delete*PermissionsBoundary`) are handled by
  `PE-MODIFY-PERMISSIONS-BOUNDARY`.
- The written document is fixed to a single `Allow * on *` inline policy; an
  attacker could write any document, so this is a sufficient witness.
- Writing an inline policy on another user, or on a group the caller is not a
  member of, is not reported as the caller's escalation.
- Policy ARNs use the path-less form `arn:aws:iam::<account-id>:<user|group|role>/<name>`;
  paths in ARNs are not represented in the snapshot schema.
- When several candidates are exploitable for the same source, only one witness
  edge/finding is reported.

## Rule: `PE-MODIFY-PERMISSIONS-BOUNDARY`

"Modify a permissions boundary to gain admin-equivalent permissions."

A permission boundary caps the effective permissions of an IAM user or role.
`iam:PutUserPermissionsBoundary` / `iam:PutRolePermissionsBoundary` replace the
boundary, and `iam:DeleteUserPermissionsBoundary` /
`iam:DeleteRolePermissionsBoundary` remove it. A principal that can replace a
restrictive boundary with a permissive one (`Allow * on *`) or delete it gains
the permissions its identity policies already grant without the cap.

For every principal `P` (user or role), candidates:

1. **Self-escalation** (only when `P` is not already admin-equivalent):
   - a user `P` may call `iam:PutUserPermissionsBoundary` or
     `iam:DeleteUserPermissionsBoundary` on its own ARN;
   - a role `P` may call `iam:PutRolePermissionsBoundary` or
     `iam:DeleteRolePermissionsBoundary` on its own ARN.
   `Delete*` requires the caller to currently have a boundary.
2. **Assumable role** `R` (`R != P`) that is not currently admin-equivalent:
   `P` may call `iam:PutRolePermissionsBoundary` or
   `iam:DeleteRolePermissionsBoundary` on `R`'s ARN, `P`'s identity policy
   allows `sts:AssumeRole` on `R.arn`, and `R`'s trust policy allows `P`.
   `Delete*` requires `R` to currently have a boundary.

For each candidate the boundary action is evaluated first, then the affected
principal is probed for `*` on `*` in the post-change state: boundary replaced
by a synthetic permissive policy (`Allow * on *`, `Sid: PermissiveBoundary`)
for `Put*`, or `boundary=None` for `Delete*`. Explicit denies in identity
policies and other restrictions still apply, and a post-change `DENY`
disqualifies the candidate (scenario 132: removing the boundary does not grant
permissions the identity policy lacks).

- Steps for self-escalation: (1) boundary action on the principal's ARN,
  (2) post-change `*` on `*` probe. Steps for assumable roles add (3) identity
  allow for `sts:AssumeRole` and (4) trust allow.
- All steps `ALLOW` → confirmed edge `P -> admin-equivalent` (scenarios 129
  PutUser self, 130 DeleteRole self, 131 PutRole assumable); no `DENY` with at
  least one `UNKNOWN` → unconfirmed edge.
- One witness per source principal: self-escalation candidates come before
  assumable-role candidates; the first confirmed candidate is emitted, otherwise
  the first unconfirmed one.

### Known limitations of this rule

- Cross-user targets are not modeled: changing another user's boundary does not
  let the caller act as that user. It is covered indirectly when the target
  user itself has a self-escalation edge.
- `Put*PermissionsBoundary` is modeled with a permissive `Allow * on *`
  boundary; the actual document an attacker writes is not enumerated.
- Boundary policies themselves are inline documents in the snapshot; managed
  policy ARNs cannot be referenced as boundaries in the snapshot schema.
- When several candidates are exploitable for the same source, only one witness
  edge/finding is reported.

## Rule: `PE-ADD-USER-TO-GROUP`

"Add yourself to a group that grants admin-equivalent permissions."

`iam:AddUserToGroup` adds a user to an IAM group. The resource checked by IAM
is the group ARN (the user name is a request parameter, not a resource). A user
that may add itself to a group inherits the group's inline and managed
policies; if that makes the user admin-equivalent, it is an escalation.

For every user principal `P` (sorted by ID), and every group `G` in
`Account.groups` (sorted by name) such that `G` is not already in `P.groups`:

| # | Precondition | Checked with |
|---|--------------|--------------|
| 1 | `P` may add users to `G` | `evaluate(P, "iam:AddUserToGroup", "arn:aws:iam::<acct>:group/<G>")` |
| 2 | After `P` joins `G`, `P` is admin-equivalent | copy of `P` with `G.policies` merged into `group_policies` under `group:<G>:<policy>` keys; probe `*` on `*` |

- Roles are never candidates: IAM roles cannot be members of groups. A role
  with `iam:AddUserToGroup` could add a user to a group, but that grants admin
  to a different identity and is not the role's own escalation in this model
  (scenario 054).
- Groups the caller already belongs to are skipped: adding an existing member
  is a no-op (scenario 049; a conditional admin policy on a group the caller
  already belongs to does not produce an unconfirmed edge either).
- A definite `DENY` in either step disqualifies the candidate. The post-addition
  probe runs through the same evaluator, so permission boundaries and explicit
  denies in the caller's own policies or in the group's policies still block
  admin-equivalence (scenario 052 and the group-deny unit test).
- Steps: (1) `iam:AddUserToGroup` on the group ARN, (2) post-addition `*` on
  `*` probe (evidence names the group's policies, e.g.
  `inline:group:admins:admin-full` or `managed:ops-admin`). All `ALLOW` →
  confirmed edge `P → admin-equivalent`; no `DENY` but at least one `UNKNOWN`
  → unconfirmed edge (scenario 053; also a conditional admin policy on the
  group makes the post-addition probe `UNKNOWN`).
- One witness per source principal: candidates are evaluated in sorted group
  order; the first confirmed candidate is emitted, otherwise the first
  unconfirmed one. A non-admin group does not block a later admin group.

### Known limitations of this rule

- Only self-addition is modeled: the caller adds itself to the group. Adding
  another user to an admin group is subsumed by the same permission (the caller
  can add itself instead), so it is not reported separately.
- Roles are not candidates (roles cannot be members of groups).
- Groups the caller already belongs to are skipped.
- Group ARNs use the path-less form `arn:aws:iam::<account-id>:group/<name>`;
  paths in ARNs are not represented in the snapshot schema.
- When several groups would make the caller admin-equivalent, only one witness
  edge/finding is reported.

## Rule: `PE-UPDATE-TRUST-POLICY`

"Rewrite a role's trust policy to allow yourself to assume it."

`iam:UpdateAssumeRolePolicy` replaces the trust policy of a role; the resource
checked by IAM is the role ARN. A caller that may replace it can write a trust
policy that allows itself, but it still needs an identity-based allow for
`sts:AssumeRole` on the role to actually assume it.

For every principal `P` (sorted by ID) and every role `R` (sorted by ID) such
that `P != R`:

| # | Precondition | Checked with |
|---|--------------|--------------|
| 1 | The current trust policy does not already definitely allow `P` | `principal_can_assume(account, R, P)`; if ALLOW the pair is skipped because `PE-ASSUME-ROLE` covers it |
| 2 | `P` may replace `R`'s trust policy | `evaluate(P, "iam:UpdateAssumeRolePolicy", R.arn)` |
| 3 | `P` may assume `R` | `evaluate(P, "sts:AssumeRole", R.arn)` |
| 4 | The rewritten trust policy allows `P` | synthetic `Decision(ALLOW, "the rewritten trust policy is controlled by the caller and allows this assumption")` |

- Steps: (1) `iam:UpdateAssumeRolePolicy` on the role ARN, (2) identity
  `sts:AssumeRole` on the role ARN, (3) trust `sts:AssumeRole` with the
  synthetic ALLOW decision and no evidence (rendered as its `reason:` line).
  All `ALLOW` → confirmed edge `P -> R`; no `DENY` but at least one `UNKNOWN`
  → unconfirmed edge (scenario 059). A definite `DENY` in any evaluated step
  disqualifies the candidate (scenarios 057, 058, 064, 065).
- Edges are emitted for every role `R`, privileged or not, and for both user
  and role callers, so the graph composes the rewrite with downstream rules:
  scenario 060 is `user:bob -> role:ops-role -> admin-equivalent` with edges
  `[PE-UPDATE-TRUST-POLICY, PE-PUT-POLICY]` (5 steps), and scenario 062 has a
  role caller.
- If the current trust policy already definitely allows `P` and `P` has the
  identity `sts:AssumeRole` allow, `PE-ASSUME-ROLE` reports the assumption
  (scenario 061) and this rule skips the pair to avoid a duplicate edge. If the
  current trust is conditional (`UNKNOWN`), it is not skipped: the rewrite is a
  confirmed route while `PE-ASSUME-ROLE` stays unconfirmed.
- Self-target (`P == R`) is skipped: rewriting your own role's trust policy
  does not add identity permissions, and assuming yourself is excluded by the
  graph as a cycle.

### Known limitations of this rule

- Both `iam:UpdateAssumeRolePolicy` and an identity `sts:AssumeRole` allow are
  required; rewriting trust alone does not grant the identity permission.
- The trust side is synthetic: the rule does not enumerate the document the
  attacker would write beyond "it allows the caller". Conditions the attacker
  could or could not satisfy in the current trust policy are not considered
  (the rewrite replaces the entire document).
- Roles whose current trust already definitely allows the caller are skipped
  (covered by `PE-ASSUME-ROLE`).
- Self-target is skipped; role ARNs use the path-less form
  `arn:aws:iam::<account-id>:role/<name>`.

## Graph and path search

- Nodes: principal IDs (`user:alice`, `role:lambda-admin`), plus the virtual
  terminal node `admin-equivalent` used by self-escalation rules.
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
list; the top-level `rule` field is the first edge's rule (for example scenario
027's two-hop finding has `rule: PE-ASSUME-ROLE` with edges
`[PE-ASSUME-ROLE, PE-CREATE-POLICY-VERSION]`).

## Report schema (`iam-pe.report/v1`)

```json
{
  "schema": "iam-pe.report/v1",
  "tool": "iam-pe",
  "tool_version": "0.2.0",
  "scenario": "001-passrole-lambda-admin",
  "notices": [
    "Service control policies (SCPs) are not evaluated; ...",
    "Session policies are not evaluated; ...",
    "Resource-based policies are not evaluated except the existing trust-policy handling ...",
    "Permission boundaries are only partially evaluated: ...",
    "Confirmed paths may still be blocked by unseen controls ..."
  ],
  "findings": [
    {
      "id": "F-001",
      "stable_id": "sha256:...",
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
          "evidence": [{"policy": "inline:user:alice:dev-policy", "effect": "Allow", "sid": "PassAdminRole", "statement_index": 0, "detail": ""}],
          "enablers": [{
            "id": "policy_statement:inline:user:alice:dev-policy#statement[0]",
            "type": "policy_statement",
            "policy": "inline:user:alice:dev-policy",
            "effect": "Allow",
            "sid": "PassAdminRole",
            "statement_index": 0,
            "action": "iam:PassRole",
            "resource": "arn:aws:iam::111122223333:role/lambda-admin",
            "detail": "",
            "synthetic": false
          }]
        }
      ],
      "remediation": "..."
    }
  ],
  "unconfirmed": [
    {"id": "U-001", "stable_id": "sha256:...", "rule": "...", "source": "...", "target": "...", "steps": []}
  ],
  "summary": {"findings": 1, "unconfirmed": 0}
}
```

When `--chokepoints` is supplied, the report also contains `chokepoints` (a
ranked list) and `chokepoint_summary`; both fields are omitted otherwise.

- `target` is the target principal ID (`user:...` / `role:...`) or the virtual
  node `admin-equivalent` for self-escalation findings; `path` lists the node
  IDs in order and ends with `admin-equivalent` in that case.
- `context` (optional) — present in the JSON report only when a non-empty
  condition context was supplied via `--context` / `--context-file`, as a
  sorted object mapping condition keys to their supplied values.
- `stable_id` — additive deterministic ID on every finding and unconfirmed
  item. It is `sha256:` plus the SHA-256 hex digest of canonical JSON for
  `(rule_id, source, target, ordered steps)`, where each step is
  `{"action": lowercased action, "resource": resource}`. Decisions, evidence,
  descriptions, and index-based `id` values are excluded, so an unconfirmed
  path that becomes confirmed keeps the same stable ID. Existing `id` values
  (`F-001`, `U-001`) remain unchanged.
- `enablers` — additive list on every finding/unconfirmed step identifying the
  policy statement, trust statement, or permission-boundary allow behind the
  step. Each item has `id`, `type` (`policy_statement`, `trust_statement`, or
  `boundary`), `policy`, `effect`, `sid`, `statement_index`, `action`,
  `resource`, `detail`, and `synthetic`; trust entries add `trust_element`.
  Existing `evidence` objects are unchanged. Boundary allows are carried on
  `Decision.boundary_evidence` and appear only in `enablers`; synthetic
  post-state evidence from rule probes is marked `synthetic: true`.
- `chokepoints` / `chokepoint_summary` — optional fields present only with
  `--chokepoints`; see the Chokepoint analysis section.
- `notices` — top-level list of strings always present in every `analyze`
  report. It states that SCPs are not evaluated, session policies are not
  evaluated, resource-based policies are not evaluated except the existing
  trust-policy handling for `sts:AssumeRole`, permission boundaries are only
  partially evaluated as implemented (boundary allow/deny filtering for modeled
  identity-policy requests), and confirmed paths may still be blocked by unseen
  controls. The same list is rendered by the text, JSON, and Markdown outputs.
- `text` — human-readable (default); prints the notices before findings or the
  no-findings message and renders Chokepoints when requested.
- `json` — machine-readable, used by tests and the benchmark harness.
- `markdown` — Markdown report with summary, notices, findings, steps,
  evidence, remediation, an unconfirmed section when present, and a Chokepoints
  section when requested.
- `mermaid` — `flowchart LR` of findings (confirmed edges solid, unconfirmed
  dashed). Mermaid is a graph view only; use text, JSON, or Markdown for the
  notices and chokepoints.
- `--fail-on-finding` exits with code 2 when `summary.findings > 0` (useful in
  CI). Invalid input (including malformed context arguments) exits with code 1.

## Chokepoint analysis (`--chokepoints`)

```bash
python -m iam_pe analyze <snapshot.json> --chokepoints
python -m iam_pe analyze <snapshot.json> --chokepoints --include-unconfirmed
```

`iam_pe.chokepoints.build_chokepoints(report, include_unconfirmed=...)`
reduces the reported paths to a deterministic hitting-set problem over the
step enablers. By default only confirmed findings are considered;
`--include-unconfirmed` adds unconfirmed paths to the same input. Each path is
represented by the sorted IDs of its actionable enablers. Synthetic enablers
(post-state probe documents) are excluded; if a path has no non-synthetic
allow enabler it falls back to remaining non-synthetic enablers and finally to
all available enablers.

Let the candidate count be the number of unique actionable enablers across the
selected paths. If the candidate count is 20 or fewer, the exact minimum
hitting set is found by branching on the uncovered path with the fewest
candidate enablers and breaking ties by lexicographic sorted tuple of enabler
IDs. If the candidate count is greater than 20, a greedy approximation selects
the enabler covering the most still-uncovered paths at each iteration, breaking
ties by lexicographically smallest enabler ID. The chosen method (`exact` or
`greedy`) is recorded in `chokepoint_summary.method` and on each entry.

Selected enablers are ranked by number of paths closed (descending) and then by
enabler ID, and each entry contains `rank`, `enabler_id`, an `enabler`
descriptor, the exact enabler fields (`type`, `policy`, `sid`,
`statement_index`, `action`, `resource`, `trust_element`, `effect`, `detail`,
`synthetic`, plus `actions`, `resources`, and trust-element lists), `closes`,
`total_paths`, `closes_text` (`"closes N of M paths"`), stable `path_ids` and
index `finding_ids`, an `alternative_mitigation` derived from the closing
rules' remediation guidance when available (otherwise `null`), `method`, and
the review caveat. `chokepoint_summary` contains `method`, `candidate_count`,
`total_paths`, `confirmed_paths`, `unconfirmed_paths`, `selected_count`,
`covered_paths`, `include_unconfirmed`, and `caveat`.

Every entry and the summary state that selected enablers are candidates to
review because removing or restricting them may break legitimate use or other
workloads. The model is deliberately approximate: hitting a path means the
selected enabler occurs in at least one of its steps, so a step supported by
multiple independent allow statements may survive removal of just one; the
analysis covers the reported paths (bounded by `--max-paths`) and should be
reviewed against full statement evidence, conditions, resource scope, and
dependents before any change.

## Diff (`diff`)

```bash
python -m iam_pe diff <before.json> <after.json>
    [--format text|json|markdown] [--context KEY=VALUE] [--context-file PATH]
    [--max-paths 50] [--fail-on-new] [--account-id ID] [--region us-east-1]
```

`iam_pe.diff.load_diff_input(path)` auto-detects an `iam-pe.snapshot/v1`
snapshot or an offline AWS authorization-details export (single object or list
of pages, converted with the same importer) and returns `(Account, warnings)`.
The CLI analyzes both inputs with `analyze_account` using the same context and
`--max-paths`, then `build_diff(before_report, after_report)` matches entries
by `stable_id`:

- entries only in `after` are `new` (each tagged `confirmed` or `unconfirmed`);
- entries only in `before` are `resolved`;
- entries in both with different status are `changed` with `before_status`,
  `after_status`, and `change` (for example `unconfirmed->confirmed`);
- entries in both with the same status contribute to `unchanged` /
  `unchanged_count`.

The diff report schema is `iam-pe.diff.report/v1` and includes `summary`,
`new`, `resolved`, `changed`, `unchanged_count`, and the same `notices` list as
`analyze`. Output formats are text, JSON, and Markdown. `--fail-on-new` exits 2
when any `new` entry is confirmed or any `changed` entry transitions to
`confirmed`; new unconfirmed entries and transitions away from confirmed do not
trigger it. Diff is intended to compare findings from the same installed
`iam-pe` version: stable IDs are deterministic within a version, but a future
change to rule semantics or the canonical step definition can change IDs and
make paths appear new or resolved.

## Sanitization (`sanitize`)

```bash
python -m iam_pe sanitize <snapshot-or-export.json> [-o sanitized.json]
    [--map-file local-sanitize-map.json]
```

`iam_pe.sanitize.sanitize_document(data)` accepts an
`iam-pe.snapshot/v1` object, an AWS `get-account-authorization-details` object,
or a JSON list of paginated export page objects. It returns
`(sanitized_document, mapping_document)` without calling AWS. The optional
mapping document has schema `iam-pe.sanitize-map/v1` and tabs
`{"schema", "accounts", "names"}` mapping original identifiers to pseudonyms;
it is written only when `--map-file PATH` is supplied and should never be
committed.

The pseudonymizer is deterministic and structure-preserving:

- 12-digit account IDs are replaced digit-by-digit with a different 12-digit
  value; non-numeric account fields such as `aws` are preserved.
- IAM entity names (users, roles, groups, inline and managed policy names,
  functions, instance profiles, and IAM paths) are replaced by same-length
  strings using a fixed per-character substitution for upper-case letters,
  lower-case letters, and digits. Punctuation, `/` path separators, `*`/`?`
  wildcards, and `${...}` policy variables are preserved.
- ARNs keep partition, service, region, account field position, resource type,
  path structure, and wildcards; account IDs and resource names are mapped
  consistently. S3/SQS/SNS resource names and IAM role/user/group/policy/
  instance-profile paths are mapped per segment; service keywords such as
  `role`, `policy`, `function`, or `instance` stay intact.

A per-character substitution is used instead of independent hashes so that
same-name references map identically across keys, policy documents, trust
policies, and ARNs, and wildcard relationships remain semantically intact (a
pattern such as `arn:aws:iam::<acct>:role/ci-*` still matches the sanitized
name of role `ci-deploy`). Unknown string fields are scanned for ARNs and
standalone 12-digit account IDs. This is pseudonymization, not anonymization:
length and structure leak, and the mapping file can reverse it.

Corpus round-trip tests sanitize every frozen scenario, reload the sanitized
snapshot, and compare `analyze` verdict shapes (summary counts, rules, source/
target kinds, actions, decisions) with the original. See
[validation.md](validation.md) for the CloudGoat sandbox protocol and measured
large-snapshot performance.

## AWS export import (`import` / `convert`)

```bash
python -m iam_pe import <export.json> [-o snapshot.json] [--name NAME]
    [--account-id 123456789012] [--region us-east-1]
```

`aws_import.convert_authorization_details(data, *, name, region="us-east-1",
account_id=None)` converts the JSON returned by the offline AWS CLI command
`aws iam get-account-authorization-details` into an `iam-pe.snapshot/v1`
document and returns `(snapshot, warnings)`; malformed input raises
`AuthorizationDetailsError`. `data` may be a single export object or a JSON
list of paginated response objects; a list is merged in order before mapping,
missing optional detail-list keys and empty lists are treated as empty, and a
truncated export (`IsTruncated: true` on a single object or on the last page of
a list) raises `AuthorizationDetailsError` with an explicit incomplete-export
message. A non-last page may carry `IsTruncated: true` when the caller supplies
the subsequent page(s). The CLI prints warnings to stderr, writes the snapshot
to stdout unless `-o PATH` is given, and exits 1 with `error:` on failure.

Mapping:

- `UserDetailList` → `users` (inline policies, attached managed policies, group
  memberships, `PermissionsBoundary` inlined as the user's `boundary`
  document); `GroupDetailList` → `groups`; `RoleDetailList` → `roles`
  (`AssumeRolePolicyDocument` → `trust_policy`, inline/attached policies,
  boundary). Policy documents may be objects, JSON strings or URL-encoded JSON
  strings.
- `Policies` → `managed_policies` with full `PolicyVersionList` history,
  `DefaultVersionId` (falling back to `IsDefaultVersion`/single version) and
  the real policy `arn`. Policy names that collide (for example AWS-managed
  `ReadOnlyAccess` and a customer-managed `ReadOnlyAccess`, or path-qualified
  duplicates) are disambiguated as `Name#2`, `Name#3`, … while each policy's
  real ARN is preserved in its entry.
- `InstanceProfileList` on each role → `instance_profiles` (profile name →
  role name, with duplicate/malformed entries warned about). The
  `instance_profiles` key is always emitted (possibly `{}`), so imported
  snapshots use strict instance-profile checks in `PE-PASSROLE-EC2`.
- Account ID is detected from ARNs; missing or multiple detected account IDs
  are an error unless `--account-id` is supplied. A supplied ID that differs
  from ARNs in the input produces a warning. Region defaults to `us-east-1`
  (authorization details are global; region is used only for region-scoped ARNs
  probed by rules).

Warnings (non-fatal):

- login profiles do not exist in the export, so every imported user defaults to
  `login_profile: false`; login-profile rules should be treated as advisory on
  imported snapshots until the flag is filled in manually;
- Lambda functions do not exist in the export, so `functions` is empty
  (`PE-UPDATE-FUNCTION-CODE` and trigger modeling cannot run);
- attachments or permission boundaries referencing policy ARNs missing from
  `Policies` are skipped with a warning;
- a group referenced by a user but missing from `GroupDetailList` gets an empty
  stub group plus a warning;
- malformed or duplicate instance-profile entries are skipped with warnings;
- `DefaultVersionId` disagreeing with `IsDefaultVersion` produces a warning
  and uses `DefaultVersionId`;
- a truncated export is not a warning: it is an error, because analyzing an
  incomplete account can miss principals or policies.

## Trust / external exposure analysis (`trust` command)

`python -m iam_pe trust <snapshot.json> [--format text|json] [--fail-on-external]`
classifies every role's trust policy (schema `iam-pe.trust.report/v1`). It is a
separate view from `analyze`: it asks "who does this role's trust policy allow
to call `sts:AssumeRole`?", not "can an in-account principal reach admin?".

Exposure classes (headline per role = most severe across its Allow
`sts:AssumeRole` statements; priority order as listed):

| Class | Meaning |
|-------|---------|
| `public` | Any AWS principal; no condition that restricts an arbitrary caller (`Principal: "*"`, `{"AWS": "*"}`, or a condition that does not narrow the caller). Non-narrowing guards such as `sts:ExternalId` / `aws:SecureTransport` are still listed under `restrictions`. |
| `cross_account_wildcard` | Principals in another account matched by a wildcard: `StringLike` / `ArnLike` on `aws:PrincipalArn` (e.g. `arn:aws:iam::999988887777:role/ci-*` or `arn:aws:iam::*:root`), a wildcard `aws:PrincipalAccount`, or a wildcard in the account field. |
| `cross_account_specific` | A named foreign account (`arn:aws:iam::<id>:root` or 12-digit account ID) or an exact foreign principal ARN, including when narrowed by an exact `aws:PrincipalArn` / `aws:PrincipalAccount` condition. |
| `guarded` | A nominal wildcard narrowed by a condition that does not pin a concrete principal: `aws:PrincipalOrgID`, `aws:SourceArn`, `aws:SourceAccount`, `aws:SourceVpce`. |
| `unknown` | Depends on unsupported semantics: `NotPrincipal`, `Federated` / `CanonicalUser`, wildcard inside a principal ARN, `Not*` condition operators on narrowing keys, unsupported condition keys/operators, or contradictory scopes. |
| `same_account` | Only principals in the role's own account (own-account root, account ID or exact own ARN; wildcard ARN within the own account). |
| `none` | No `Allow sts:AssumeRole` for IAM principals (service-only trust, no trust policy, other actions only). |

Per-statement classification:

- Principal entries are parsed into tags: `any`, `foreign_account`,
  `foreign_principal`, `same_account`, `same_principal`, `Service`, or
  `unknown` (with a reason). Wildcards inside a `Principal` ARN are not valid
  IAM matching and yield `unknown`; `{"AWS": "*"}` is `any`.
- The `Condition` block is scanned structurally. Narrowing keys
  (`aws:PrincipalArn`, `aws:PrincipalAccount`, `aws:PrincipalOrgID`,
  `aws:SourceArn`, `aws:SourceAccount`, `aws:SourceVpce`) with
  `StringEquals` / `ArnEquals` / `StringLike` / `ArnLike` produce a condition
  scope; when several are AND-combined the most specific wins (`same_account` →
  `cross_account_specific` → `cross_account_wildcard` → `guarded` → `public`).
  Non-narrowing keys (`sts:ExternalId`, `aws:MultiFactorAuthPresent`,
  `aws:SecureTransport`) are recorded as `restrictions` without changing the
  scope. Any other key, a negated operator on a narrowing key, or an
  unsupported operator makes the statement `unknown`.
- Effective scope: `any` takes the condition scope (or `public`); a
  same-account base stays `same_account` unless the condition scope contradicts
  it (`unknown`); a foreign base takes the condition scope for
  `same_account` / `cross_account_*` and otherwise stays
  `cross_account_specific` with guards listed.

Restrictions are rendered as `Key=value` (multiple values joined with `|`).

Advisories (deterministic reasons attached to statements, roles and the JSON
report):

- `cross_account_without_external_id` — statement/role exposure is
  `cross_account_specific` or `cross_account_wildcard` and no
  `sts:ExternalId` condition is present.
- `wildcard_principal_arn_condition` — a `StringLike` / `ArnLike` condition is
  used on `aws:PrincipalArn`.
- `service_trust_without_source_conditions` — a service-principal Allow
  statement has none of `aws:SourceArn`, `aws:SourceAccount`,
  `aws:SourceVpce` (confused-deputy hardening guidance).

`--fail-on-external` exits with code 2 when any role is in an external class
(`public`, `cross_account_wildcard`, `cross_account_specific`, `guarded`).

### Known limitations of the trust analysis

- `Deny` statements in trust policies are not netted against exposure classes:
  only `Allow sts:AssumeRole` statements are classified (an Allow paired with a
  matching Deny is still reported).
- Only `sts:AssumeRole` is analyzed; `sts:AssumeRoleWithSAML`,
  `sts:AssumeRoleWithWebIdentity` and `sts:TagSession` are ignored.
- Conditions are inspected structurally rather than by evaluating a full set of
  probe requests; `aws:PrincipalOrgID` assumes the principal can be in the
  organization (it is reported as `guarded`, not resolved against an org
  membership list).
- Cross-account `Deny` and organization-level guards (`aws:PrincipalOrgPaths`)
  are not modeled; multiple accounts are not resolved beyond the ARN account
  field.
- A snapshot is still single-account: roles in foreign accounts are represented
  only by their ARN/account ID in trust policies.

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
  and unconfirmed flag match `expected.json` for every scenario (001–148).
  `tests/test_trust_corpus.py` checks the `trust` block (role, exposure,
  restrictions, advisories, services) for the trust-exposure scenarios
  (010–018). `tests/test_aws_import.py` round-trips corpus snapshots through
  the AWS export importer and checks the analysis is unchanged for scenarios
  whose semantics the export can express (skipping Lambda functions, login
  profiles, and legacy EC2 snapshots without explicit instance profiles).

## Benchmark methodology and measured results

Goal: compare `iam-pe` with existing tools on a frozen corpus and report
*differences in what question each tool answers*, not "tool X failed".

Tools in scope:

| Tool | Role |
|------|------|
| Cloudsplaining | Policy-level findings on the same policy documents |
| PMapper (`principalmapper`) | Graph-based analysis via its offline library functions |
| IAM Access Analyzer | Trust / external-access comparison **table only** |

Rules:

- Every tool result is produced by a script in `benchmark/` and recorded with
  tool version, exact command and date; raw tool evidence is stored under
  `benchmark/raw/<tool>/<scenario>/`. Cloudsplaining's multi-megabyte full
  findings/HTML reports stay in a temporary directory and are reproducible from
  the recorded command; the verbatim `PrivilegeEscalation` blocks and all
  verdict details are stored.
- Normalized verdict per tool/scenario: `flagged`, `not_flagged`,
  `not_applicable`, `error`.
- **IAM Access Analyzer** is an AWS service that analyzes live account state.
  It is not an offline JSON tool, so it is not given a row in the per-scenario
  corpus matrix. It belongs in the trust/external-access comparison table with
  its question ("who outside the zone of trust can access this resource?"),
  input (live account) and output (findings). Running it against scenarios
  would require deploying them in a sandbox account, which is optional future
  work and was not done.
- Behavior of other tools (inputs they accept, findings they produce) is
  established by installing and running them, not from memory.
- Per-scenario results are read as: does the scenario's ground truth fall
  within the question the tool asks? If not, the cell is `not_applicable`.

Measured 2026-12-26 with Cloudsplaining 0.9.1 and Principal Mapper
(`principalmapper`) 1.1.5 on all 148 scenarios (details, raw output and
per-scenario analysis in `benchmark/results.md` and `benchmark/README.md`):

| Ground truth (n) | Cloudsplaining: flagged / not | Cloudsplaining `-aR`: flagged / not | PMapper: flagged / not |
|------------------|-------------------------------|-------------------------------------|------------------------|
| `confirmed` (60) | 41 / 19 | 46 / 14 | 38 / 22 |
| `none` (65) | 45 / 20 | 45 / 20 | 12 / 53 |
| `unconfirmed-only` (14) | 10 / 4 | 10 / 4 | 1 / 13 |
| `trust-exposure` (9) | not_applicable | not_applicable | not_applicable |

Differences are attributed to the question/target and modeling choices:
Cloudsplaining scans policy documents (flagging already-admin targets'
policies and unconstrained policies neutralized by denies or boundaries, while
missing resource-scoped escalation permissions, including the login-profile
caller policies in scenarios 115–125 and the new-rule caller policies in
126–148), and PMapper's graph analysis differs on cross-principal policy
modification, `iam:AddUserToGroup`, `iam:SetDefaultPolicyVersion`,
`iam:UpdateLoginProfile` with missing login-profile data,
`iam:CreateServiceSpecificCredential`, self permission-boundary modification,
the service PassRole chains outside the offline probe, permission-boundary
blindness, UpdateAssumeRolePolicy preconditions, UpdateFunctionCode without
examining Lambda triggers, literal `*` resource probes for EC2/Lambda creation,
and empty-`InstanceProfileList` EC2 profile checks (scenario 146). IAM Access
Analyzer is compared in the trust/external-access table only and was not run.
There were no tool error verdicts in the final run.

## Packaging and release readiness

`pyproject.toml` defines the `iam-pe` distribution at version `0.2.0` (matching
`iam_pe.__version__` and the report `tool_version`) with an MIT license, Python
3.11+ requirement, no runtime dependencies, classifiers, project URLs, and the
`iam-pe` console script mapped to `iam_pe.cli:main`. `LICENSE` carries the MIT
text (Copyright 2026 Omar Esam). The package changelog is `CHANGELOG.md`; the
frozen corpus/label changelog remains `corpus/CHANGELOG.md`.

The tag-triggered workflow `.github/workflows/release.yml` (`v*` tags) builds an
sdist and wheel, runs `twine check dist/*`, smoke-tests the installed wheel in
a clean virtual environment (`iam-pe --help` and an `iam-pe analyze` on a
corpus snapshot), and uploads the distributions as an artifact. It does **not**
publish: the PyPA Trusted Publishing step is present only as a comment and the
workflow permissions are read-only. Publishing later requires configuring
Trusted Publishing on PyPI and enabling `id-token: write`. At packaging time
`https://pypi.org/pypi/iam-pe/json` returned HTTP 404 (not registered); a 404 is
not a reservation, and no upload was performed. Fallback distribution names if
needed include `iam-privilege-escalation-analyzer` and `iampe` (also 404 at the
same check).

## Roadmap

1. ~~Corpus first: scenarios 001–003 + labels committed.~~ Done.
2. ~~Vertical slice: `PE-PASSROLE-LAMBDA` end-to-end + tests.~~ Done.
3. ~~`PE-ASSUME-ROLE` (identity + trust preconditions) and multi-hop paths;
   scenarios 004–009 committed first.~~ Done.
4. ~~Trust / external exposure slice: scenarios 010–018 committed first,
   `trust` command + condition operator subset implemented.~~ Done.
5. More rules, one at a time, each preceded by committed scenarios:
   ~~`iam:CreatePolicyVersion` (`PE-CREATE-POLICY-VERSION`, scenarios
   019–027, pre-implementation commit `f35a863`),
   `iam:Attach*Policy` (`PE-ATTACH-POLICY`, scenarios 028–037,
   pre-implementation commit `8fd6e8d`),
   `iam:Put*Policy` (`PE-PUT-POLICY`, scenarios 038–046,
   pre-implementation commit `d7960f9`),
   `iam:AddUserToGroup` (`PE-ADD-USER-TO-GROUP`, scenarios 047–054,
   pre-implementation commit `f14bace`),
   `iam:UpdateAssumeRolePolicy` (`PE-UPDATE-TRUST-POLICY`, scenarios 055–065,
   pre-implementation commit `ea40fc6`),
   PassRole + EC2 (`PE-PASSROLE-EC2`, scenarios 066–076, pre-implementation
   commit `a588e38`, ARN typo fixed in `bb911d2`),
   `lambda:UpdateFunctionCode` (`PE-UPDATE-FUNCTION-CODE`, scenarios 077–088,
   pre-implementation commit `f699192`),
   `iam:CreateAccessKey` (`PE-CREATE-ACCESS-KEY`, scenarios 089–098,
   pre-implementation commit `8ca8797`),
   `iam:SetDefaultPolicyVersion` (`PE-SET-DEFAULT-POLICY-VERSION`, scenarios
   105–114, pre-implementation commit `12fcb94`, with version-history schema),
   `iam:CreateLoginProfile` / `iam:UpdateLoginProfile`
   (`PE-CREATE-LOGIN-PROFILE` / `PE-UPDATE-LOGIN-PROFILE`, scenarios 115–125,
   pre-implementation commit `6bc7bbd`, with `login_profile` schema),
   `iam:CreateServiceSpecificCredential` (`PE-CREATE-SERVICE-CREDENTIAL`,
   scenarios 126–128), permissions-boundary modification
   (`PE-MODIFY-PERMISSIONS-BOUNDARY`, scenarios 129–132), PassRole service
   chains for CloudFormation / Glue / ECS / SageMaker / Data Pipeline
   (scenarios 133–143), strict EC2 instance profiles (scenarios 144–146) and
   Lambda trigger invocation (scenarios 147–148).~~ Done.
6. ~~Conditions on demand: implement string/ARN/Bool/Null, numeric, date and IP
   operators, set operators (`ForAnyValue:` / `ForAllValues:`), `...IfExists`
   modifiers, and a CLI condition context (`--context` / `--context-file`).~~
   Done. ~~AWS export importer (`import` / `convert`) with offline warnings.~~
   Done.
7. ~~Benchmark harness + results (Cloudsplaining and PMapper offline, IAM
   Access Analyzer table only).~~ Done.
8. ~~README with measured results only.~~ Done.
