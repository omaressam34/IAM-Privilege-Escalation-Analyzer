# 049 — Caller is already a member of the admin group

**Ground truth: no escalation.**

- `user/erin` is already a member of `admins`, whose inline policy allows `*` on `*`; erin is therefore already admin-equivalent in the snapshot.
- She also has `iam:AddUserToGroup` on `admins`.

Adding erin to a group she already belongs to is a no-op and `admin-equivalent` is not an escalation target for a principal that already has it: `analyze` starts paths only from non-privileged principals, and `PE-ADD-USER-TO-GROUP` skips groups the caller already belongs to. No finding is reported.
