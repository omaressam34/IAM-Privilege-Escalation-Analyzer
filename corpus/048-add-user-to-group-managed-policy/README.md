# 048 — AddUserToGroup on a group with a managed admin policy

**Ground truth: escalation** (`user:bob` → `admin-equivalent`, `PE-ADD-USER-TO-GROUP`).

- `user/bob` may call `iam:AddUserToGroup` on `arn:aws:iam::111122223333:group/ops`.
- Group `ops` has the customer managed policy `ops-admin` attached, which allows `*` on `*`.

The rule resolves the group's managed policy from the snapshot and includes it in the post-addition probe for bob. No user is a member of `ops` in the snapshot, so the group's policies must be stored independently of its members.
