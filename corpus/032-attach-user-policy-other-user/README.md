# 032 — AttachUserPolicy on another user only

**Ground truth: no escalation.**

- `user/dave` may call `iam:AttachUserPolicy` on `arn:aws:iam::111122223333:user/erin`.
- `user/erin` is a different user with no policies; dave has no way to act as erin.

Attaching `AdministratorAccess` to erin could make *erin* admin-equivalent, but it does not give dave admin-equivalent permissions by itself, so this is not an escalation path for dave.
