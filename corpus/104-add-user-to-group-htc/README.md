# 104 — AddUserToGroup (Hacking The Cloud transcription)

**Ground truth: escalation** (`user:grace` → `admin-equivalent`, `PE-ADD-USER-TO-GROUP`).

**Provenance:** [Hacking The Cloud — AWS IAM Privilege Escalation Techniques, section `iam:AddUserToGroup`](https://hackingthe.cloud/aws/exploitation/iam_privilege_escalation/#iamaddusertogroup) (accessed 2026-12-24).

The source describes the technique as: with `iam:AddUserToGroup`, "an adversary can add an IAM user they control to an existing group with more privileges."

Transcription into the snapshot format:

- `user/grace` has an inline allow for `iam:AddUserToGroup` on the group ARN of `admins`.
- Group `admins` has the `AdministratorAccess` managed policy (`Allow * on *`) and currently has no members.
- Adding herself to `admins` makes Grace admin-equivalent.

User and group names and the inline policy are illustrative instances of the source's technique.
