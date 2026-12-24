# 038 — PutUserPolicy on the caller's own user

**Ground truth: escalation** (`user:alice` → `admin-equivalent`, `PE-PUT-POLICY`).

- `user/alice` has no policies that make her admin-equivalent.
- Her inline policy allows `iam:PutUserPolicy` on `arn:aws:iam::111122223333:user/alice`.

Alice can write an inline policy on her own user that allows `*` on `*`, so she becomes admin-equivalent directly. The rule evaluates the post-modification state with the same evaluator (boundary and explicit denies still apply).
