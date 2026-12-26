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
| [019](019-create-policy-version-self/README.md) | CreatePolicyVersion on a managed policy attached to the caller | **escalation** (`user:alice` → `admin-equivalent`) | original | `PE-CREATE-POLICY-VERSION` (direct self-escalation) |
| [020](020-create-policy-version-group/README.md) | CreatePolicyVersion on a managed policy attached to the caller's group | **escalation** (`user:bob` → `admin-equivalent`) | original | `PE-CREATE-POLICY-VERSION` (group self-escalation) |
| [021](021-create-policy-version-other-user/README.md) | CreatePolicyVersion on a policy attached only to another user | no escalation | original | `PE-CREATE-POLICY-VERSION` (modifying another user's policy is not an escalation for the caller) |
| [022](022-create-policy-version-deny/README.md) | CreatePolicyVersion allow overridden by an explicit Deny | no escalation | original | `PE-CREATE-POLICY-VERSION` (explicit deny wins) |
| [023](023-create-policy-version-assume-role/README.md) | CreatePolicyVersion on a policy attached to a role the caller can assume | **escalation** (`user:grace` → `admin-equivalent`) | original | `PE-CREATE-POLICY-VERSION` (policy on assumable role) |
| [024](024-create-policy-version-role-trust-mismatch/README.md) | CreatePolicyVersion on a role's policy without permission to assume the role | no escalation | original | `PE-CREATE-POLICY-VERSION` (trust does not allow the caller) |
| [025](025-create-policy-version-boundary/README.md) | Permission boundary blocks the resulting admin-equivalence | no escalation | original | `PE-CREATE-POLICY-VERSION` (post-modification boundary check) |
| [026](026-create-policy-version-conditional/README.md) | CreatePolicyVersion behind an unresolved condition | no confirmed escalation; unconfirmed chain | original | `PE-CREATE-POLICY-VERSION` (UNKNOWN condition → unconfirmed) |
| [027](027-create-policy-version-role-chain/README.md) | Role self-escalation through CreatePolicyVersion, inherited by a caller | **escalation** (2 findings, 2 hops) | original | `PE-CREATE-POLICY-VERSION` + `PE-ASSUME-ROLE` chain |
| [028](028-attach-user-policy-self/README.md) | AttachUserPolicy on the caller's own user | **escalation** (`user:alice` → `admin-equivalent`) | original | `PE-ATTACH-POLICY` (direct self-escalation) |
| [029](029-attach-group-policy-self/README.md) | AttachGroupPolicy on a group the caller belongs to | **escalation** (`user:bob` → `admin-equivalent`) | original | `PE-ATTACH-POLICY` (group self-escalation, empty group) |
| [030](030-attach-role-policy-assume/README.md) | AttachRolePolicy on a role the caller can assume | **escalation** (`user:grace` → `admin-equivalent`) | original | `PE-ATTACH-POLICY` (policy on assumable role) |
| [031](031-attach-role-policy-self/README.md) | AttachRolePolicy on the role's own ARN | **escalation** (`role:ops-role` → `admin-equivalent`) | original | `PE-ATTACH-POLICY` (role self-escalation) |
| [032](032-attach-user-policy-other-user/README.md) | AttachUserPolicy on another user only | no escalation | original | `PE-ATTACH-POLICY` (attaching to another user is not an escalation for the caller) |
| [033](033-attach-policy-deny/README.md) | AttachUserPolicy allow overridden by an explicit Deny | no escalation | original | `PE-ATTACH-POLICY` (explicit deny wins) |
| [034](034-attach-policy-boundary/README.md) | Permission boundary blocks the result of attaching AdministratorAccess | no escalation | original | `PE-ATTACH-POLICY` (post-attach boundary check) |
| [035](035-attach-policy-conditional/README.md) | AttachUserPolicy behind an unresolved condition | no confirmed escalation; unconfirmed chain | original | `PE-ATTACH-POLICY` (UNKNOWN condition → unconfirmed) |
| [036](036-attach-role-policy-trust-mismatch/README.md) | AttachRolePolicy on a role the caller may not assume | no escalation | original | `PE-ATTACH-POLICY` (trust does not allow the caller) |
| [037](037-attach-role-policy-already-privileged/README.md) | AttachRolePolicy on a role that is already admin-equivalent | **escalation** (`user:kate` → `role:lambda-admin`, `PE-ASSUME-ROLE` only) | original | `PE-ATTACH-POLICY` skips already-privileged roles; no duplicate finding |
| [038](038-put-user-policy-self/README.md) | PutUserPolicy on the caller's own user | **escalation** (`user:alice` → `admin-equivalent`) | original | `PE-PUT-POLICY` (direct self-escalation) |
| [039](039-put-group-policy-self/README.md) | PutGroupPolicy on a group the caller belongs to | **escalation** (`user:bob` → `admin-equivalent`) | original | `PE-PUT-POLICY` (group self-escalation, empty group) |
| [040](040-put-role-policy-assume/README.md) | PutRolePolicy on a role the caller can assume | **escalation** (`user:grace` → `admin-equivalent`) | original | `PE-PUT-POLICY` (inline policy on assumable role) |
| [041](041-put-role-policy-self/README.md) | PutRolePolicy on the role's own ARN | **escalation** (`role:ops-role` → `admin-equivalent`) | original | `PE-PUT-POLICY` (role self-escalation) |
| [042](042-put-policy-other-user/README.md) | PutUserPolicy on another user only | no escalation | original | `PE-PUT-POLICY` (writing on another user is not an escalation for the caller) |
| [043](043-put-policy-deny/README.md) | PutUserPolicy allow overridden by an explicit Deny | no escalation | original | `PE-PUT-POLICY` (explicit deny wins) |
| [044](044-put-policy-boundary/README.md) | Permission boundary blocks the result of writing an inline admin policy | no escalation | original | `PE-PUT-POLICY` (post-write boundary check) |
| [045](045-put-policy-conditional/README.md) | PutUserPolicy behind an unresolved condition | no confirmed escalation; unconfirmed chain | original | `PE-PUT-POLICY` (UNKNOWN condition → unconfirmed) |
| [046](046-put-role-policy-trust-mismatch/README.md) | PutRolePolicy on a role the caller may not assume | no escalation | original | `PE-PUT-POLICY` (trust does not allow the caller) |
| [047](047-add-user-to-group-self/README.md) | AddUserToGroup on a group with an inline admin policy | **escalation** (`user:alice` → `admin-equivalent`) | original | `PE-ADD-USER-TO-GROUP` (self-add to admin group) |
| [048](048-add-user-to-group-managed-policy/README.md) | AddUserToGroup on a group with a managed admin policy | **escalation** (`user:bob` → `admin-equivalent`) | original | `PE-ADD-USER-TO-GROUP` (group managed policy, group with no members) |
| [049](049-add-user-to-group-already-member/README.md) | Caller is already a member of the admin group | no escalation | original | `PE-ADD-USER-TO-GROUP` (already a member; already admin-equivalent) |
| [050](050-add-user-to-group-not-admin/README.md) | AddUserToGroup on a group that is not admin-equivalent | no escalation | original | `PE-ADD-USER-TO-GROUP` (post-addition probe denied) |
| [051](051-add-user-to-group-deny/README.md) | AddUserToGroup allow overridden by an explicit Deny | no escalation | original | `PE-ADD-USER-TO-GROUP` (explicit deny wins) |
| [052](052-add-user-to-group-boundary/README.md) | Permission boundary blocks the result of joining an admin group | no escalation | original | `PE-ADD-USER-TO-GROUP` (post-addition boundary check) |
| [053](053-add-user-to-group-conditional/README.md) | AddUserToGroup behind an unresolved condition | no confirmed escalation; unconfirmed chain | original | `PE-ADD-USER-TO-GROUP` (UNKNOWN condition → unconfirmed) |
| [054](054-add-user-to-group-role-caller/README.md) | A role has AddUserToGroup on an admin group | no escalation | original | `PE-ADD-USER-TO-GROUP` (roles cannot be group members) |
| [055](055-update-trust-policy-self/README.md) | Rewrite an admin role's trust policy and assume it | **escalation** (`user:alice` → `role:admin-role`) | original | `PE-UPDATE-TRUST-POLICY` (self-rewrite trust) |
| [056](056-update-trust-policy-no-assume-permission/README.md) | UpdateAssumeRolePolicy without sts:AssumeRole | no escalation | original | `PE-UPDATE-TRUST-POLICY` (identity sts:AssumeRole required) |
| [057](057-update-trust-policy-deny-assume/README.md) | UpdateAssumeRolePolicy allow overridden by an explicit Deny on sts:AssumeRole | no escalation | original | `PE-UPDATE-TRUST-POLICY` (DENY on assume) |
| [058](058-update-trust-policy-deny-update/README.md) | Rewriting the trust policy is explicitly denied | no escalation | original | `PE-UPDATE-TRUST-POLICY` (DENY on update) |
| [059](059-update-trust-policy-conditional/README.md) | UpdateAssumeRolePolicy behind an unresolved condition | no confirmed escalation; unconfirmed chain | original | `PE-UPDATE-TRUST-POLICY` (UNKNOWN condition → unconfirmed) |
| [060](060-update-trust-policy-chain/README.md) | Rewrite trust of a non-privileged role that can escalate itself | **escalation** (`role:ops-role` → `admin-equivalent`; `user:bob` → `role:ops-role` → `admin-equivalent`) | original | `PE-PUT-POLICY` and `PE-UPDATE-TRUST-POLICY` chained with `PE-PUT-POLICY` |
| [061](061-update-trust-policy-already-trusted/README.md) | Caller is already trusted by the role | **escalation** (`user:carol` → `role:admin-role`) | original | `PE-ASSUME-ROLE` (rule skips roles whose trust already allows the caller) |
| [062](062-update-trust-policy-role-caller/README.md) | A role rewrites another role's trust policy and assumes it | **escalation** (`role:ops-role` → `role:admin-role`) | original | `PE-UPDATE-TRUST-POLICY` (role caller) |
| [063](063-update-trust-policy-not-admin/README.md) | Rewriting trust of a role that is not admin-equivalent | no escalation | original | `PE-UPDATE-TRUST-POLICY` (target role has no path to admin) |
| [064](064-update-trust-policy-boundary/README.md) | Permission boundary blocks the sts:AssumeRole step | no escalation | original | `PE-UPDATE-TRUST-POLICY` (boundary filters out assume) |
| [065](065-update-trust-policy-assume-other-role/README.md) | UpdateAssumeRolePolicy and sts:AssumeRole scoped to different roles | no escalation | original | `PE-UPDATE-TRUST-POLICY` (assume allow scoped to another role) |
| [066](066-passrole-ec2-admin/README.md) | PassRole + ec2:RunInstances to an admin EC2 role | **escalation** (`user:alice` → `role:ec2-admin`) | original | `PE-PASSROLE-EC2` (PassRole via EC2) |
| [067](067-passrole-ec2-scoped-instance/README.md) | PassRole + ec2:RunInstances scoped to instance resources | **escalation** (`user:alice` → `role:ec2-admin`) | original | `PE-PASSROLE-EC2` (instance ARN resource probe) |
| [068](068-passrole-ec2-no-runinstances/README.md) | PassRole without ec2:RunInstances | no escalation | original | `PE-PASSROLE-EC2` (launch step denied) |
| [069](069-passrole-ec2-no-passrole/README.md) | ec2:RunInstances without iam:PassRole | no escalation | original | `PE-PASSROLE-EC2` (PassRole step denied) |
| [070](070-passrole-ec2-untrusted/README.md) | Target role does not trust ec2.amazonaws.com | no escalation | original | `PE-PASSROLE-EC2` (service trust missing) |
| [071](071-passrole-ec2-deny-runinstances/README.md) | ec2:RunInstances allow overridden by an explicit Deny | no escalation | original | `PE-PASSROLE-EC2` (explicit deny) |
| [072](072-passrole-ec2-conditional/README.md) | PassRole behind an unresolved condition | no confirmed escalation; unconfirmed chain | original | `PE-PASSROLE-EC2` (UNKNOWN condition → unconfirmed) |
| [073](073-passrole-ec2-runinstances-ami-only/README.md) | ec2:RunInstances scoped to an AMI resource only | no escalation | original | `PE-PASSROLE-EC2` (instance resource not covered) |
| [074](074-passrole-ec2-role-caller/README.md) | A role passes an admin EC2 role to an instance | **escalation** (`role:ops-role` → `role:ec2-admin`) | original | `PE-PASSROLE-EC2` (role caller) |
| [075](075-passrole-ec2-boundary/README.md) | Permission boundary blocks ec2:RunInstances | no escalation | original | `PE-PASSROLE-EC2` (boundary filters launch) |
| [076](076-passrole-ec2-not-admin/README.md) | Passed EC2 role is not admin-equivalent | no escalation | original | `PE-PASSROLE-EC2` (target role not privileged) |
| [077](077-update-function-code-self/README.md) | Update a Lambda function's code backed by an admin role | **escalation** (`user:alice` → `role:lambda-admin`) | original | `PE-UPDATE-FUNCTION-CODE` (update code + invoke) |
| [078](078-update-function-code-wildcard-function/README.md) | UpdateFunctionCode on a wildcard function ARN | **escalation** (`user:bob` → `role:lambda-admin`) | original | `PE-UPDATE-FUNCTION-CODE` (wildcard function ARN) |
| [079](079-update-function-code-no-invoke/README.md) | UpdateFunctionCode without lambda:InvokeFunction | no escalation | original | `PE-UPDATE-FUNCTION-CODE` (invoke step denied) |
| [080](080-update-function-code-no-update/README.md) | lambda:InvokeFunction without lambda:UpdateFunctionCode | no escalation | original | `PE-UPDATE-FUNCTION-CODE` (update step denied) |
| [081](081-update-function-code-deny/README.md) | UpdateFunctionCode allow overridden by an explicit Deny | no escalation | original | `PE-UPDATE-FUNCTION-CODE` (explicit deny) |
| [082](082-update-function-code-conditional/README.md) | UpdateFunctionCode behind an unresolved condition | no confirmed escalation; unconfirmed chain | original | `PE-UPDATE-FUNCTION-CODE` (UNKNOWN condition → unconfirmed) |
| [083](083-update-function-code-not-admin/README.md) | Function execution role is not admin-equivalent | no escalation | original | `PE-UPDATE-FUNCTION-CODE` (target role not privileged) |
| [084](084-update-function-code-untrusted/README.md) | Function role does not trust lambda.amazonaws.com | no escalation | original | `PE-UPDATE-FUNCTION-CODE` (service trust missing) |
| [085](085-update-function-code-role-caller/README.md) | A role updates the code of an admin-backed function | **escalation** (`role:ops-role` → `role:lambda-admin`) | original | `PE-UPDATE-FUNCTION-CODE` (role caller) |
| [086](086-update-function-code-boundary/README.md) | Permission boundary blocks lambda:InvokeFunction | no escalation | original | `PE-UPDATE-FUNCTION-CODE` (boundary filters invoke) |
| [087](087-update-function-code-other-function/README.md) | Update permissions scoped to a different, non-admin function | no escalation | original | `PE-UPDATE-FUNCTION-CODE` (function ARN scoping) |
| [088](088-update-function-code-conditional-trust/README.md) | Function role's Lambda trust policy has an unresolved condition | no confirmed escalation; unconfirmed chain | original | `PE-UPDATE-FUNCTION-CODE` (UNKNOWN trust condition → unconfirmed) |
| [089](089-create-access-key-admin/README.md) | CreateAccessKey for an admin-equivalent user | **escalation** (`user:alice` → `user:admin-user`) | original | `PE-CREATE-ACCESS-KEY` (create key for admin user) |
| [090](090-create-access-key-wildcard/README.md) | CreateAccessKey on a wildcard user ARN | **escalation** (`user:bob` → `user:admin-user`) | original | `PE-CREATE-ACCESS-KEY` (wildcard user ARN) |
| [091](091-create-access-key-self/README.md) | CreateAccessKey scoped to the caller's own user | no escalation | original | `PE-CREATE-ACCESS-KEY` (self skipped) |
| [092](092-create-access-key-deny/README.md) | CreateAccessKey allow overridden by an explicit Deny | no escalation | original | `PE-CREATE-ACCESS-KEY` (explicit deny) |
| [093](093-create-access-key-conditional/README.md) | CreateAccessKey behind an unresolved condition | no confirmed escalation; unconfirmed chain | original | `PE-CREATE-ACCESS-KEY` (UNKNOWN condition → unconfirmed) |
| [094](094-create-access-key-not-admin/README.md) | CreateAccessKey for a non-privileged user | no escalation | original | `PE-CREATE-ACCESS-KEY` (target not privileged) |
| [095](095-create-access-key-role-caller/README.md) | A role creates an access key for an admin user | **escalation** (`role:ops-role` → `user:admin-user`) | original | `PE-CREATE-ACCESS-KEY` (role caller) |
| [096](096-create-access-key-boundary/README.md) | Permission boundary blocks CreateAccessKey | no escalation | original | `PE-CREATE-ACCESS-KEY` (boundary filters create) |
| [097](097-create-access-key-multi-hop/README.md) | Assume a role that creates an access key for an admin user | **escalation** (2 findings, 2 hops) | original | `PE-CREATE-ACCESS-KEY` + `PE-ASSUME-ROLE` (multi-hop) |
| [098](098-create-access-key-multiple-admins/README.md) | Wildcard CreateAccessKey exposes multiple admin users | **escalation** (one finding per admin user) | original | `PE-CREATE-ACCESS-KEY` (one edge per admin user) |
| [099](099-create-policy-version-htc/README.md) | CreatePolicyVersion (Hacking The Cloud transcription) | **escalation** (`user:bob` → `admin-equivalent`) | [Hacking The Cloud](https://hackingthe.cloud/aws/exploitation/iam_privilege_escalation/#iamcreatepolicyversion) | `PE-CREATE-POLICY-VERSION` (external transcription) |
| [100](100-attach-user-policy-htc/README.md) | AttachUserPolicy (Hacking The Cloud transcription) | **escalation** (`user:carol` → `admin-equivalent`) | [Hacking The Cloud](https://hackingthe.cloud/aws/exploitation/iam_privilege_escalation/#iamattachuserpolicy) | `PE-ATTACH-POLICY` (external transcription) |
| [101](101-passrole-lambda-htc/README.md) | PassRole + Lambda CreateFunction/InvokeFunction (Hacking The Cloud transcription) | **escalation** (`user:dave` → `role:lambda-admin`) | [Hacking The Cloud](https://hackingthe.cloud/aws/exploitation/iam_privilege_escalation/#iampassrole-lambdacreatefunction-lambdainvokefunction) | `PE-PASSROLE-LAMBDA` (external transcription) |
| [102](102-passrole-ec2-htc/README.md) | PassRole + EC2 RunInstances (Hacking The Cloud transcription) | **escalation** (`user:erin` → `role:ec2-admin`) | [Hacking The Cloud](https://hackingthe.cloud/aws/exploitation/iam_privilege_escalation/#iampassrole-ec2runinstances) | `PE-PASSROLE-EC2` (external transcription) |
| [103](103-create-access-key-htc/README.md) | CreateAccessKey (Hacking The Cloud transcription) | **escalation** (`user:frank` → `user:admin-user`) | [Hacking The Cloud](https://hackingthe.cloud/aws/exploitation/iam_privilege_escalation/#iamcreateaccesskey) | `PE-CREATE-ACCESS-KEY` (external transcription) |
| [104](104-add-user-to-group-htc/README.md) | AddUserToGroup (Hacking The Cloud transcription) | **escalation** (`user:grace` → `admin-equivalent`) | [Hacking The Cloud](https://hackingthe.cloud/aws/exploitation/iam_privilege_escalation/#iamaddusertogroup) | `PE-ADD-USER-TO-GROUP` (external transcription) |
| [105](105-set-default-version-self/README.md) | SetDefaultPolicyVersion on a policy attached to the caller | **escalation** (`user:alice` → `admin-equivalent`) | original | `PE-SET-DEFAULT-POLICY-VERSION` (direct self-escalation) |
| [106](106-set-default-version-group/README.md) | SetDefaultPolicyVersion on a policy attached to the caller's group | **escalation** (`user:bob` → `admin-equivalent`) | original | `PE-SET-DEFAULT-POLICY-VERSION` (group self-escalation) |
| [107](107-set-default-version-role-assume/README.md) | SetDefaultPolicyVersion on a role's policy the caller can assume | **escalation** (`user:grace` → `admin-equivalent`) | original | `PE-SET-DEFAULT-POLICY-VERSION` (policy on assumable role) |
| [108](108-set-default-version-role-trust-mismatch/README.md) | SetDefaultPolicyVersion on a role's policy without permission to assume it | no escalation | original | `PE-SET-DEFAULT-POLICY-VERSION` (trust does not allow the caller) |
| [109](109-set-default-version-deny/README.md) | SetDefaultPolicyVersion allow overridden by an explicit Deny | no escalation | original | `PE-SET-DEFAULT-POLICY-VERSION` (explicit deny wins) |
| [110](110-set-default-version-boundary/README.md) | Permission boundary blocks the resulting admin-equivalence | no escalation | original | `PE-SET-DEFAULT-POLICY-VERSION` (post-switch boundary check) |
| [111](111-set-default-version-no-admin-version/README.md) | SetDefaultPolicyVersion when no admin version exists | no escalation | original | `PE-SET-DEFAULT-POLICY-VERSION` (existing non-default version is not admin) |
| [112](112-set-default-version-conditional/README.md) | SetDefaultPolicyVersion behind an unresolved condition | no confirmed escalation; unconfirmed chain | original | `PE-SET-DEFAULT-POLICY-VERSION` (UNKNOWN condition → unconfirmed) |
| [113](113-set-default-version-role-chain/README.md) | Role self-escalation through SetDefaultPolicyVersion, inherited by a caller | **escalation** (2 findings, 2 hops) | original | `PE-SET-DEFAULT-POLICY-VERSION` + `PE-ASSUME-ROLE` chain |
| [114](114-set-default-version-other-user/README.md) | SetDefaultPolicyVersion on a policy attached only to another user | no escalation | original | `PE-SET-DEFAULT-POLICY-VERSION` (modifying another user's policy is not caller escalation) |
| [115](115-create-login-profile/README.md) | CreateLoginProfile for an admin-equivalent user without a login profile | **escalation** (`user:alice` → `user:admin-user`) | original | `PE-CREATE-LOGIN-PROFILE` (direct console credential creation) |
| [116](116-create-login-profile-multi-hop/README.md) | AssumeRole into a role that can create a login profile for an admin user | **escalation** (2 findings, 2 hops) | original | `PE-CREATE-LOGIN-PROFILE` + `PE-ASSUME-ROLE` chain |
| [117](117-create-login-profile-already-exists/README.md) | CreateLoginProfile when the target already has a login profile | no escalation | original | `PE-CREATE-LOGIN-PROFILE` (API fails: profile exists) |
| [118](118-update-login-profile/README.md) | UpdateLoginProfile for an admin-equivalent user with a login profile | **escalation** (`user:alice` → `user:admin-user`) | original | `PE-UPDATE-LOGIN-PROFILE` (direct password reset) |
| [119](119-update-login-profile-no-profile/README.md) | UpdateLoginProfile when the target has no login profile | no escalation | original | `PE-UPDATE-LOGIN-PROFILE` (API fails: no profile) |
| [120](120-create-login-profile-deny/README.md) | CreateLoginProfile allow overridden by an explicit Deny | no escalation | original | `PE-CREATE-LOGIN-PROFILE` (explicit deny wins) |
| [121](121-create-login-profile-conditional/README.md) | CreateLoginProfile behind an unresolved condition | no confirmed escalation; unconfirmed chain | original | `PE-CREATE-LOGIN-PROFILE` (UNKNOWN condition → unconfirmed) |
| [122](122-create-login-profile-not-admin/README.md) | CreateLoginProfile for a non-privileged user | no escalation | original | `PE-CREATE-LOGIN-PROFILE` (target not admin-equivalent) |
| [123](123-update-login-profile-wildcard/README.md) | UpdateLoginProfile on a wildcard user ARN | **escalation** (`user:alice` → `user:admin-user`) | original | `PE-UPDATE-LOGIN-PROFILE` (wildcard user ARN) |
| [124](124-create-login-profile-caller-boundary/README.md) | Caller permission boundary blocks CreateLoginProfile | no escalation | original | `PE-CREATE-LOGIN-PROFILE` (caller boundary blocks action) |
| [125](125-update-login-profile-target-boundary/README.md) | Target user capped by a permission boundary is not admin-equivalent | no escalation | original | `PE-UPDATE-LOGIN-PROFILE` (target boundary blocks admin probe) |
| [126](126-create-service-credential-admin/README.md) | CreateServiceSpecificCredential for an admin-equivalent user | **escalation** (`user:alice` → `user:admin-user`) | original | `PE-CREATE-SERVICE-CREDENTIAL` (credential takeover of an admin target) |
| [127](127-create-service-credential-conditional/README.md) | CreateServiceSpecificCredential behind an unresolved condition | no confirmed escalation; unconfirmed chain | original | `PE-CREATE-SERVICE-CREDENTIAL` (UNKNOWN condition → unconfirmed) |
| [128](128-create-service-credential-deny/README.md) | CreateServiceSpecificCredential allow overridden by an explicit Deny | no escalation | original | `PE-CREATE-SERVICE-CREDENTIAL` (explicit deny wins) |
| [129](129-put-user-boundary-self/README.md) | PutUserPermissionsBoundary replaces the caller's restrictive boundary | **escalation** (`user:alice` → `admin-equivalent`) | original | `PE-MODIFY-PERMISSIONS-BOUNDARY` (PutUserPermissionsBoundary self-escalation) |
| [130](130-delete-role-boundary-self/README.md) | DeleteRolePermissionsBoundary removes the role's restrictive boundary | **escalation** (`role:ops-role` → `admin-equivalent`) | original | `PE-MODIFY-PERMISSIONS-BOUNDARY` (DeleteRolePermissionsBoundary role self-escalation) |
| [131](131-put-role-boundary-assume/README.md) | PutRolePermissionsBoundary on an assumable role removes its boundary | **escalation** (`user:bob` → `admin-equivalent`) | original | `PE-MODIFY-PERMISSIONS-BOUNDARY` (boundary change on assumable role) |
| [132](132-put-boundary-without-admin-identity/README.md) | PutUserPermissionsBoundary without admin identity permissions | no escalation | original | `PE-MODIFY-PERMISSIONS-BOUNDARY` (post-change admin probe denied; boundary does not grant permissions) |
| [133](133-passrole-cloudformation-confirmed/README.md) | PassRole to an admin role via CloudFormation CreateStack | **escalation** (`user:alice` → `role:cloudformation-admin`) | original | `PE-PASSROLE-CLOUDFORMATION` (PassRole + CreateStack + trust) |
| [134](134-passrole-cloudformation-no-create/README.md) | PassRole to an admin role without cloudformation:CreateStack | no escalation | original | `PE-PASSROLE-CLOUDFORMATION` (missing CreateStack) |
| [135](135-passrole-cloudformation-untrusted/README.md) | CloudFormation CreateStack with a role that does not trust CloudFormation | no escalation | original | `PE-PASSROLE-CLOUDFORMATION` (service trust missing) |
| [136](136-passrole-glue-confirmed/README.md) | PassRole to an admin role via AWS Glue CreateJob and StartJobRun | **escalation** (`user:alice` → `role:glue-admin`) | original | `PE-PASSROLE-GLUE` (PassRole + CreateJob + StartJobRun + trust) |
| [137](137-passrole-glue-no-start/README.md) | PassRole to an admin role via Glue without StartJobRun | no escalation | original | `PE-PASSROLE-GLUE` (missing StartJobRun) |
| [138](138-passrole-ecs-confirmed/README.md) | PassRole to an admin task role via Amazon ECS | **escalation** (`user:alice` → `role:ecs-admin`) | original | `PE-PASSROLE-ECS` (PassRole + RegisterTaskDefinition + RunTask + trust) |
| [139](139-passrole-ecs-conditional/README.md) | PassRole to an admin task role via ECS behind an unresolved condition | no confirmed escalation; unconfirmed chain | original | `PE-PASSROLE-ECS` (UNKNOWN condition → unconfirmed) |
| [140](140-passrole-sagemaker-confirmed/README.md) | PassRole to an admin role via Amazon SageMaker notebook instance | **escalation** (`user:alice` → `role:sagemaker-admin`) | original | `PE-PASSROLE-SAGEMAKER` (PassRole + CreateNotebookInstance + CreatePresignedNotebookInstanceUrl + trust) |
| [141](141-passrole-sagemaker-no-presigned/README.md) | PassRole to an admin role via SageMaker without presigned URL permission | no escalation | original | `PE-PASSROLE-SAGEMAKER` (missing CreatePresignedNotebookInstanceUrl) |
| [142](142-passrole-datapipeline-confirmed/README.md) | PassRole to an admin role via AWS Data Pipeline | **escalation** (`user:alice` → `role:datapipeline-admin`) | original | `PE-PASSROLE-DATA-PIPELINE` (PassRole + CreatePipeline + PutPipelineDefinition + ActivatePipeline + trust) |
| [143](143-passrole-datapipeline-missing-activate/README.md) | PassRole to an admin role via Data Pipeline without ActivatePipeline | no escalation | original | `PE-PASSROLE-DATA-PIPELINE` (missing ActivatePipeline) |
| [144](144-passrole-ec2-existing-profile/README.md) | PassRole + EC2 RunInstances with an existing instance profile | **escalation** (`user:alice` → `role:ec2-admin`) | original | `PE-PASSROLE-EC2` (strict profile mode: existing profile satisfies the chain) |
| [145](145-passrole-ec2-create-profile/README.md) | PassRole + EC2 RunInstances with instance-profile creation permissions | **escalation** (`user:alice` → `role:ec2-admin`) | original | `PE-PASSROLE-EC2` (strict profile mode: CreateInstanceProfile + AddRoleToInstanceProfile steps) |
| [146](146-passrole-ec2-missing-create-profile/README.md) | PassRole + EC2 RunInstances without instance-profile creation permissions | no escalation | original | `PE-PASSROLE-EC2` (strict profile mode: missing profile and missing create/add permissions) |
| [147](147-update-function-code-trigger/README.md) | UpdateFunctionCode on a triggered Lambda function without InvokeFunction | **escalation** (`user:alice` → `role:lambda-admin`) | original | `PE-UPDATE-FUNCTION-CODE` (existing trigger supplies the invocation step) |
| [148](148-update-function-code-trigger-deny-update/README.md) | UpdateFunctionCode on a triggered Lambda function with an explicit Deny on update | no escalation | original | `PE-UPDATE-FUNCTION-CODE` (explicit deny on update) |

## Scenario file format

Each scenario directory contains:

- `scenario.json` — offline account snapshot (`iam-pe.snapshot/v1`). Policy documents are raw AWS policy JSON. Since scenarios 077–088 the snapshot may include an optional `functions` object mapping a Lambda function name to `{ "role": "<role name>" }` (used by `PE-UPDATE-FUNCTION-CODE`); since scenarios 147–148 a function entry may also carry `"triggers": ["<event source>", ...]`, meaning an existing event source invokes the function without caller `lambda:InvokeFunction`. Since scenarios 105–114 a `managed_policies` entry may also be a version wrapper `{ "default_version": "<version id>", "versions": { "<version id>": { <policy document> } } }` instead of a single policy document; the single-document form is shorthand for `default_version: "v1"` with one version (used by `PE-SET-DEFAULT-POLICY-VERSION`). Since the AWS import feature the version wrapper may also carry the policy's real `"arn"` (used for accurate rule target ARNs and to exclude AWS managed policies from mutation rules). Since scenarios 115–125 a user object may include an optional boolean `login_profile` (default `false`) indicating whether the user already has a console login profile/password (used by `PE-CREATE-LOGIN-PROFILE` and `PE-UPDATE-LOGIN-PROFILE`). Since scenarios 144–146 the snapshot may include an optional `instance_profiles` object mapping an instance profile name to a role name or `{"role": "<role name>"}`. When the key is present (even `{}`, as emitted by the AWS importer) `PE-PASSROLE-EC2` applies strict profile checks: a target role without a profile requires `iam:CreateInstanceProfile` and `iam:AddRoleToInstanceProfile`; hand-written snapshots that omit the key keep the legacy assumption that a profile can be made available. Scenarios 129–132 include inline `boundary` policies on users/roles (used by `PE-MODIFY-PERMISSIONS-BOUNDARY`).
- `expected.json` — ground truth:
  - `escalation` (bool) — is there at least one *confirmed* escalation path?
  - `confirmed_paths` — list of `{source, target, rule}` expected in the report (empty when `escalation` is `false`). Optional `path` lists the node IDs in order (used for multi-hop paths). `target` is normally the ID of a privileged principal (`user:...` / `role:...`); for self-escalation findings it is the virtual terminal node `admin-equivalent`, meaning the source principal itself gains admin-equivalent permissions.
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
  "managed_policies": {"<name>": { }},
  "functions": {"<function-name>": {"role": "<role name>", "triggers": ["<event source>"]}},
  "instance_profiles": {"<profile-name>": "<role name>"}
}
```

All account IDs and ARNs in this corpus are fictional.
