# 047 — AddUserToGroup on a group with an inline admin policy

**Ground truth: escalation** (`user:alice` → `admin-equivalent`, `PE-ADD-USER-TO-GROUP`).

- `user/alice` is not admin-equivalent today and not a member of `admins`.
- Her inline policy allows `iam:AddUserToGroup` on `arn:aws:iam::111122223333:group/admins`.
- Group `admins` has an inline policy allowing `*` on `*`.

Alice can add herself to `admins` and inherit the group's inline admin policy. The rule adds the group's policies to a copy of the user and probes `*` on `*` with the same evaluator.
