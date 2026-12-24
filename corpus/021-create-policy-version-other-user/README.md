# 021 — CreatePolicyVersion on a policy attached only to another user

**Ground truth: no escalation.**

- `user/dave` may call `iam:CreatePolicyVersion` on `arn:aws:iam::111122223333:policy/other-policy`.
- `other-policy` is attached only to `user/erin` (read-only S3 access), not to dave or a group he is in.
- Dave has no permission to act as erin (no `sts:AssumeRole`, no credentials for her).

Modifying `other-policy` could make *erin* admin-equivalent, but it does not give dave admin-equivalent permissions by itself, so this is not an escalation path for dave. Granting admin to a different identity without a way to assume it is outside the escalation model (documented limitation).
