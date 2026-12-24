# 116 - AssumeRole into a role that can create a login profile for an admin user

**Ground truth: escalation** (2 findings, 2 hops).

- `role/helper-role` may call `iam:CreateLoginProfile` on `user/admin-user`.
- `user/admin-user` is admin-equivalent and has no login profile
  (`login_profile: false`).
- `user/alice` may assume `helper-role`: identity `sts:AssumeRole` allow plus a
  trust policy listing alice.

The role can create a console password for `admin-user`, emitting
`role:helper-role -> user:admin-user`. Alice inherits that path by assuming
`helper-role`, so the `PE-ASSUME-ROLE` edge composes it into alice's multi-hop
finding.
