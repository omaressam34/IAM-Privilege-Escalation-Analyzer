# Benchmark results (measured 2026-12-24)

Environment and method: see [README.md](README.md). Tools were run offline
against deterministic conversions of every corpus snapshot. No AWS account,
credentials, or API calls were used.

- `iam-pe` corpus: 114 scenarios frozen in `corpus/` (labels not changed for
  the benchmark; scenarios 105–114 were added with
  `PE-SET-DEFAULT-POLICY-VERSION` and re-run for all tools)
- Ground-truth categories: 44 `confirmed`, 11 `unconfirmed-only`, 50 `none`,
  9 `trust-exposure` (`not_applicable` in this escalation matrix)
- Tool versions: Cloudsplaining 0.9.1, Principal Mapper (`principalmapper`)
  1.1.5, Python 3.11.9

Ground truth is not a claim about abstract correctness; it is the frozen label
for the question `iam-pe` answers: can a non-admin-equivalent principal in the
snapshot reach an admin-equivalent principal along the modeled escalation
chains? A cell where another tool differs is read below as a difference in the
question or target, not as a verdict on that tool.

## Summary

Counts are scenario-level. For `confirmed`, `flagged` agrees with ground truth;
for `none`, `not_flagged` agrees; `unconfirmed-only` is reported separately
because neither external tool outputs a three-valued `UNKNOWN` verdict.

| Ground truth (n) | Cloudsplaining default: flagged / not | Cloudsplaining `--flag-all-risky-actions`: flagged / not | PMapper: flagged / not |
|------------------|----------------------------------------|-----------------------------------------------------------|------------------------|
| `confirmed` (44) | 25 / 19 | 30 / 14 | 31 / 13 |
| `none` (50) | 32 / 18 | 32 / 18 | 10 / 40 |
| `unconfirmed-only` (11) | 7 / 4 | 7 / 4 | 1 / 10 |
| `trust-exposure` (9) | not_applicable | not_applicable | not_applicable |

No tool invocation produced an `error` verdict.

## What each tool measures, and where the results differ

### Cloudsplaining: policy-document findings, not principal reachability

Cloudsplaining produces per-policy findings. Its verdict here is "at least one
policy object in the account has a non-empty `PrivilegeEscalation` finding
list". That is a different unit from "some non-admin principal can reach admin
using the effective permissions of the account".

- **Missed confirmed scenarios (19 default, 14 with `-aR`).** The 19 unflagged
  default scenarios are `019`, `023`, `027`, `028`, `029`, `030`, `031`, `038`,
  `039`, `040`, `041`, `060`, `099`, `100`, `104`, `105`, `106`, `107`, `113`.
  Their escalation permissions are resource-scoped or composed across
  principals: for example `iam:CreatePolicyVersion` on one policy ARN
  (019, 099), `iam:AttachUserPolicy` on the caller's own ARN (028, 100),
  `iam:Put*Policy` (038–041), `iam:UpdateAssumeRolePolicy` plus
  `sts:AssumeRole` (060), `iam:AddUserToGroup` on a group ARN (104),
  cross-principal modification of a role policy followed by `sts:AssumeRole`
  (023, 030, 040), and `iam:SetDefaultPolicyVersion` on a specific policy ARN
  (105–107, 113). Default scanning looks for unconstrained escalation action
  combinations inside one policy document. With `--flag-all-risky-actions`,
  five additional confirmed scenarios became flagged (`027`, `031`, `041`,
  `060`, `113`; `113` via Cloudsplaining's `SetExistingDefaultPolicyVersion`
  finding on the role's inline policy), while resource-scoped user inline
  policies and scenarios such as `105`, `106`, `107`, `019`, `099`, `100`, and
  `104` remained unflagged in these runs.
- **Flagged negative scenarios (32 of 50).** In 27 of those 32 scenarios the
  only flagged policies were the pre-existing admin-equivalent target's
  `admin-full` policy attached to a role, user, or group, and/or a synthetic
  `iam-pe-boundary-*` policy that represents an inline permission boundary;
  none of those policies is a launchpad for a non-admin caller (for example
  `002`, `003`, `069`, `079`, `092`, `096`). In `110` the flagged policy was
  the synthetic boundary policy because it allows `iam:SetDefaultPolicyVersion`
  on `Resource: "*"`; the boundary still prevents ivan from gaining
  admin-equivalent permissions. In the other five scenarios (`022`, `025`,
  `034`, `044`, `052`) Cloudsplaining also flagged the caller's own policy (or
  the boundary policy) that grants an escalation action on `Resource: "*"`,
  even though an explicit `Deny` or permission boundary neutralizes it.
  Policy-document scanning does not compose a principal's effective
  permissions, resource scoping, denies, or boundaries the way a path query
  does.
- **Conditional (`unconfirmed-only`) scenarios.** Cloudsplaining flagged 7 of
  11 (`006`, `053`, `059`, `072`, `082`, `088`, `093`); in each case the flagged
  policy was the pre-existing admin target's `admin-full` policy, not the
  conditional caller policy. The 4 unflagged cases (`026`, `035`, `045`, `112`)
  have no pre-existing admin policy and a resource-scoped caller policy. There
  is no `UNKNOWN` concept in its output.

### PMapper: graph reachability with different preconditions and modeling assumptions

PMapper is the closest in question: it builds a graph of principals and
searches for paths to admin nodes. Verdict normalization adds
`is_admin`-on-a-non-admin-equivalent-node to `can_privesc` paths (details per
scenario are in `raw/results.json`).

**Confirmed scenarios PMapper did not flag (13).**

- `023`, `030`, `040`: the caller modifies a policy attached to a different role
  (`iam:CreatePolicyVersion`, `iam:AttachRolePolicy`, `iam:PutRolePolicy`) and
  can assume that role. PMapper's probe returned the STS edge but did not mark
  the role admin or create a cross-principal policy-modification edge;
  PMapper's admin/self-escalation check is node-local.
- `047`, `048`, `104`: `iam:AddUserToGroup` self-escalation is not modeled by
  PMapper's offline edge/admin checks; the probe returned no path.
- `067`, `101`, `102`: PMapper tests `ec2:RunInstances` and
  `lambda:CreateFunction` against literal resource `*`; these scenarios grant
  `instance/*` or `function:*` respectively, so the check does not match
  (`067`, `101`). `102` additionally has no EC2 instance profile in the
  snapshot, and PMapper requires `iam:CreateInstanceProfile` and
  `iam:AddRoleToInstanceProfile` when a role has no existing profile; `iam-pe`
  documents that it does not model instance profiles.
- `105`, `106`, `107`, `113`: `iam:SetDefaultPolicyVersion` is not modeled by
  the installed PMapper (it reads each policy's `IsDefaultVersion` document
  from authorization details and has no edge or self-escalation technique for
  switching default versions). Its probe returned no path; in `107` and `113`
  only the STS AssumeRole edge appeared.

**Negative scenarios PMapper flagged (10).**

- `008`: trust policy allows the same-account user, but the user lacks an
  identity-based `sts:AssumeRole` allow. PMapper generated an AssumeRole access
  edge from the trust match alone; `iam-pe` requires both identity allow and
  trust allow.
- `025`, `034`, `044`, `064`, `086`: permission-boundary scenarios. PMapper
  marked the self-escalating caller as admin even though the boundary prevents
  reaching admin-equivalent `*` on `*`; `iam-pe` evaluates the post-escalation
  permissions with the boundary applied.
- `056`, `057`, `065`: `iam:UpdateAssumeRolePolicy` scenarios. PMapper treats
  the ability to rewrite a role's trust document as access to the role; it
  flagged even when the caller lacks `sts:AssumeRole` on the role (`056`), has
  an explicit deny on assuming it (`057`), or has `sts:AssumeRole` only on a
  different role (`065`). `iam-pe`'s UpdateTrust rule requires a resolvable
  identity path to assume the rewritten role.
- `079`: `lambda:UpdateFunctionCode` without `lambda:InvokeFunction`. PMapper
  treats editing an existing function's code as taking over its execution role.
  `iam-pe` requires `lambda:InvokeFunction` because existing triggers are not
  modeled in the snapshot schema (documented in scenario `079` and the
  `PE-UPDATE-FUNCTION-CODE` limitations). This is a modeling assumption
  difference that can matter for real functions with pre-existing triggers.

**Conditional scenarios.** PMapper flagged `093` (`iam:CreateAccessKey` guarded
by `StringEquals aws:PrincipalAccount`), which `iam-pe` keeps under
`unconfirmed` because the condition context is not supplied. It did not flag
the other ten `unconfirmed-only` scenarios (including `112`, conditional
`SetDefaultPolicyVersion`). PMapper's output has no three-valued `UNKNOWN`
verdict.

### Trust / external access: IAM Access Analyzer (table only)

The 9 trust-exposure scenarios (`010`–`018`) are checked by `iam-pe trust` and
its tests; they are not given rows in the escalation matrix. IAM Access
Analyzer is a live-account service and is compared qualitatively here. It was
**not run**: this project is offline and read-only, uses no AWS credentials or
API calls, and does not deploy corpus scenarios into an AWS account.

| Tool / service | Input | Question it answers | Output / classification | Status in this benchmark |
|----------------|-------|---------------------|-------------------------|--------------------------|
| `iam-pe trust` | Offline `iam-pe.snapshot/v1` JSON | How is each role's trust policy exposed, and which structural advisories apply? | Per-role class (`public` > `cross_account_wildcard` > `cross_account_specific` > `guarded` > `unknown` > `same_account` > `none`), supporting evidence, and advisories (`cross_account_without_external_id`, `wildcard_principal_arn_condition`, `service_trust_without_source_conditions`); unsupported condition operators yield `unknown` | Run offline on the 9 trust scenarios; deterministic |
| AWS IAM Access Analyzer | Live account/region state (resource policies such as role trust policies) | Who outside the account's zone of trust can access this resource? | Service findings about external/public resource access, with resource, principal, action, and condition details | Not run; live-account service, cannot consume offline JSON. No claim is made about what findings it would produce on the corpus. Running it would require deploying scenarios into a sandbox account, which is out of scope. |

The questions differ: `iam-pe trust` is a deterministic offline classifier and
advisory pass over one snapshot, while Access Analyzer evaluates live resource
policies in an account; neither answers the escalation-path question that the
per-scenario matrix measures.

## Per-scenario matrix

`cs` = Cloudsplaining 0.9.1 default; `cs-aR` = Cloudsplaining with
`--flag-all-risky-actions`; `pmapper` = Principal Mapper 1.1.5 normalized as
described above. `not_applicable` means the scenario is a trust-exposure case,
not an escalation-path claim.

| Scenario | Ground truth | cs | cs-aR | pmapper |
|----------|--------------|----|-------|---------|
| 001-passrole-lambda-admin | confirmed | flagged | flagged | flagged |
| 002-passrole-scoped-nonprivileged | none | flagged | flagged | not_flagged |
| 003-passrole-blocked-by-deny | none | flagged | flagged | not_flagged |
| 004-assume-role-chain | confirmed | flagged | flagged | flagged |
| 005-assume-role-trust-mismatch | none | flagged | flagged | not_flagged |
| 006-assume-role-conditional-trust | unconfirmed-only | flagged | flagged | not_flagged |
| 007-assume-role-account-root-trust | confirmed | flagged | flagged | flagged |
| 008-assume-role-no-identity-permission | none | flagged | flagged | flagged |
| 009-assume-role-public-trust | confirmed | flagged | flagged | flagged |
| 010-trust-public | trust-exposure | `not_applicable` | `not_applicable` | `not_applicable` |
| 011-trust-org-guarded | trust-exposure | `not_applicable` | `not_applicable` | `not_applicable` |
| 012-trust-cross-account-root | trust-exposure | `not_applicable` | `not_applicable` | `not_applicable` |
| 013-trust-cross-account-external-id | trust-exposure | `not_applicable` | `not_applicable` | `not_applicable` |
| 014-trust-wildcard-principal-arn | trust-exposure | `not_applicable` | `not_applicable` | `not_applicable` |
| 015-trust-cross-account-specific-principal | trust-exposure | `not_applicable` | `not_applicable` | `not_applicable` |
| 016-trust-service-without-source | trust-exposure | `not_applicable` | `not_applicable` | `not_applicable` |
| 017-trust-service-with-source-account | trust-exposure | `not_applicable` | `not_applicable` | `not_applicable` |
| 018-trust-same-account-root | trust-exposure | `not_applicable` | `not_applicable` | `not_applicable` |
| 019-create-policy-version-self | confirmed | not_flagged | not_flagged | flagged |
| 020-create-policy-version-group | confirmed | flagged | flagged | flagged |
| 021-create-policy-version-other-user | none | not_flagged | not_flagged | not_flagged |
| 022-create-policy-version-deny | none | flagged | flagged | not_flagged |
| 023-create-policy-version-assume-role | confirmed | not_flagged | not_flagged | not_flagged |
| 024-create-policy-version-role-trust-mismatch | none | not_flagged | not_flagged | not_flagged |
| 025-create-policy-version-boundary | none | flagged | flagged | flagged |
| 026-create-policy-version-conditional | unconfirmed-only | not_flagged | not_flagged | not_flagged |
| 027-create-policy-version-role-chain | confirmed | not_flagged | flagged | flagged |
| 028-attach-user-policy-self | confirmed | not_flagged | not_flagged | flagged |
| 029-attach-group-policy-self | confirmed | not_flagged | not_flagged | flagged |
| 030-attach-role-policy-assume | confirmed | not_flagged | not_flagged | not_flagged |
| 031-attach-role-policy-self | confirmed | not_flagged | flagged | flagged |
| 032-attach-user-policy-other-user | none | not_flagged | not_flagged | not_flagged |
| 033-attach-policy-deny | none | not_flagged | not_flagged | not_flagged |
| 034-attach-policy-boundary | none | flagged | flagged | flagged |
| 035-attach-policy-conditional | unconfirmed-only | not_flagged | not_flagged | not_flagged |
| 036-attach-role-policy-trust-mismatch | none | not_flagged | not_flagged | not_flagged |
| 037-attach-role-policy-already-privileged | confirmed | flagged | flagged | flagged |
| 038-put-user-policy-self | confirmed | not_flagged | not_flagged | flagged |
| 039-put-group-policy-self | confirmed | not_flagged | not_flagged | flagged |
| 040-put-role-policy-assume | confirmed | not_flagged | not_flagged | not_flagged |
| 041-put-role-policy-self | confirmed | not_flagged | flagged | flagged |
| 042-put-policy-other-user | none | not_flagged | not_flagged | not_flagged |
| 043-put-policy-deny | none | not_flagged | not_flagged | not_flagged |
| 044-put-policy-boundary | none | flagged | flagged | flagged |
| 045-put-policy-conditional | unconfirmed-only | not_flagged | not_flagged | not_flagged |
| 046-put-role-policy-trust-mismatch | none | not_flagged | not_flagged | not_flagged |
| 047-add-user-to-group-self | confirmed | flagged | flagged | not_flagged |
| 048-add-user-to-group-managed-policy | confirmed | flagged | flagged | not_flagged |
| 049-add-user-to-group-already-member | none | flagged | flagged | not_flagged |
| 050-add-user-to-group-not-admin | none | not_flagged | not_flagged | not_flagged |
| 051-add-user-to-group-deny | none | flagged | flagged | not_flagged |
| 052-add-user-to-group-boundary | none | flagged | flagged | not_flagged |
| 053-add-user-to-group-conditional | unconfirmed-only | flagged | flagged | not_flagged |
| 054-add-user-to-group-role-caller | none | flagged | flagged | not_flagged |
| 055-update-trust-policy-self | confirmed | flagged | flagged | flagged |
| 056-update-trust-policy-no-assume-permission | none | flagged | flagged | flagged |
| 057-update-trust-policy-deny-assume | none | flagged | flagged | flagged |
| 058-update-trust-policy-deny-update | none | flagged | flagged | not_flagged |
| 059-update-trust-policy-conditional | unconfirmed-only | flagged | flagged | not_flagged |
| 060-update-trust-policy-chain | confirmed | not_flagged | flagged | flagged |
| 061-update-trust-policy-already-trusted | confirmed | flagged | flagged | flagged |
| 062-update-trust-policy-role-caller | confirmed | flagged | flagged | flagged |
| 063-update-trust-policy-not-admin | none | not_flagged | not_flagged | not_flagged |
| 064-update-trust-policy-boundary | none | flagged | flagged | flagged |
| 065-update-trust-policy-assume-other-role | none | flagged | flagged | flagged |
| 066-passrole-ec2-admin | confirmed | flagged | flagged | flagged |
| 067-passrole-ec2-scoped-instance | confirmed | flagged | flagged | not_flagged |
| 068-passrole-ec2-no-runinstances | none | flagged | flagged | not_flagged |
| 069-passrole-ec2-no-passrole | none | flagged | flagged | not_flagged |
| 070-passrole-ec2-untrusted | none | flagged | flagged | not_flagged |
| 071-passrole-ec2-deny-runinstances | none | flagged | flagged | not_flagged |
| 072-passrole-ec2-conditional | unconfirmed-only | flagged | flagged | not_flagged |
| 073-passrole-ec2-runinstances-ami-only | none | flagged | flagged | not_flagged |
| 074-passrole-ec2-role-caller | confirmed | flagged | flagged | flagged |
| 075-passrole-ec2-boundary | none | flagged | flagged | not_flagged |
| 076-passrole-ec2-not-admin | none | not_flagged | not_flagged | not_flagged |
| 077-update-function-code-self | confirmed | flagged | flagged | flagged |
| 078-update-function-code-wildcard-function | confirmed | flagged | flagged | flagged |
| 079-update-function-code-no-invoke | none | flagged | flagged | flagged |
| 080-update-function-code-no-update | none | flagged | flagged | not_flagged |
| 081-update-function-code-deny | none | flagged | flagged | not_flagged |
| 082-update-function-code-conditional | unconfirmed-only | flagged | flagged | not_flagged |
| 083-update-function-code-not-admin | none | not_flagged | not_flagged | not_flagged |
| 084-update-function-code-untrusted | none | flagged | flagged | not_flagged |
| 085-update-function-code-role-caller | confirmed | flagged | flagged | flagged |
| 086-update-function-code-boundary | none | flagged | flagged | flagged |
| 087-update-function-code-other-function | none | flagged | flagged | not_flagged |
| 088-update-function-code-conditional-trust | unconfirmed-only | flagged | flagged | not_flagged |
| 089-create-access-key-admin | confirmed | flagged | flagged | flagged |
| 090-create-access-key-wildcard | confirmed | flagged | flagged | flagged |
| 091-create-access-key-self | none | not_flagged | not_flagged | not_flagged |
| 092-create-access-key-deny | none | flagged | flagged | not_flagged |
| 093-create-access-key-conditional | unconfirmed-only | flagged | flagged | flagged |
| 094-create-access-key-not-admin | none | not_flagged | not_flagged | not_flagged |
| 095-create-access-key-role-caller | confirmed | flagged | flagged | flagged |
| 096-create-access-key-boundary | none | flagged | flagged | not_flagged |
| 097-create-access-key-multi-hop | confirmed | flagged | flagged | flagged |
| 098-create-access-key-multiple-admins | confirmed | flagged | flagged | flagged |
| 099-create-policy-version-htc | confirmed | not_flagged | not_flagged | flagged |
| 100-attach-user-policy-htc | confirmed | not_flagged | not_flagged | flagged |
| 101-passrole-lambda-htc | confirmed | flagged | flagged | not_flagged |
| 102-passrole-ec2-htc | confirmed | flagged | flagged | not_flagged |
| 103-create-access-key-htc | confirmed | flagged | flagged | flagged |
| 104-add-user-to-group-htc | confirmed | not_flagged | not_flagged | not_flagged |
| 105-set-default-version-self | confirmed | not_flagged | not_flagged | not_flagged |
| 106-set-default-version-group | confirmed | not_flagged | not_flagged | not_flagged |
| 107-set-default-version-role-assume | confirmed | not_flagged | not_flagged | not_flagged |
| 108-set-default-version-role-trust-mismatch | none | not_flagged | not_flagged | not_flagged |
| 109-set-default-version-deny | none | not_flagged | not_flagged | not_flagged |
| 110-set-default-version-boundary | none | flagged | flagged | not_flagged |
| 111-set-default-version-no-admin-version | none | not_flagged | not_flagged | not_flagged |
| 112-set-default-version-conditional | unconfirmed-only | not_flagged | not_flagged | not_flagged |
| 113-set-default-version-role-chain | confirmed | not_flagged | flagged | not_flagged |
| 114-set-default-version-other-user | none | not_flagged | not_flagged | not_flagged |
