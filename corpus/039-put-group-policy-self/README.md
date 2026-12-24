# 039 — PutGroupPolicy on a group the caller belongs to

**Ground truth: escalation** (`user:bob` → `admin-equivalent`, `PE-PUT-POLICY`).

- `user/bob` is a member of the empty group `developers` (it has no policies today).
- Bob's inline policy allows `iam:PutGroupPolicy` on `arn:aws:iam::111122223333:group/developers`.

Writing an inline `Allow * on *` policy on `developers` makes every member admin-equivalent, including bob. Group membership comes from the snapshot's user `groups` list even though the group has no policies.
