# 020 — CreatePolicyVersion on a managed policy attached to the caller's group

**Ground truth: escalation** (`user:bob` → `admin-equivalent`, `PE-CREATE-POLICY-VERSION`).

- `user/bob` is a member of group `developers`.
- Group `developers` has the managed policy `team-policy` attached (and no inline policies).
- Bob's inline policy allows `iam:CreatePolicyVersion` on `*`.

The new default version of `team-policy` applies to every member of `developers`, including bob. Bob can make `team-policy` allow `*` on `*` and become admin-equivalent through his group membership. (The wildcard resource `*` in bob's policy matches the managed policy ARN.)
