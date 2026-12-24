# 029 — AttachGroupPolicy on a group the caller belongs to

**Ground truth: escalation** (`user:bob` → `admin-equivalent`, `PE-ATTACH-POLICY`).

- `user/bob` is a member of the empty group `developers` (it has no policies today).
- Bob's inline policy allows `iam:AttachGroupPolicy` on `arn:aws:iam::111122223333:group/developers`.

Attaching `AdministratorAccess` to `developers` makes every member of the group admin-equivalent, including bob. The rule therefore has to use group membership from the snapshot even when the group carries no policies.
