# 099 — CreatePolicyVersion (Hacking The Cloud transcription)

**Ground truth: escalation** (`user:bob` → `admin-equivalent`, `PE-CREATE-POLICY-VERSION`).

**Provenance:** [Hacking The Cloud — AWS IAM Privilege Escalation Techniques, section `iam:CreatePolicyVersion`](https://hackingthe.cloud/aws/exploitation/iam_privilege_escalation/#iamcreatepolicyversion) (accessed 2026-12-24); that page cites Rhino Security Labs, *AWS IAM Privilege Escalation – Methods and Mitigation*.

The source describes the technique as: with `iam:CreatePolicyVersion`, "an adversary can create a new version of a existing policy with more privilege. If the adversary has access to the principal that policy is attached to, they can elevate their privileges."

Transcription into the snapshot format:

- `user/bob` is attached to the managed policy `developer-policy` (which only allows `s3:ListBucket`) and has an inline allow for `iam:CreatePolicyVersion` on that policy's ARN.
- Bob can create a new default version of `developer-policy` granting `*` on `*`; because the policy is attached to him, his effective permissions become admin-equivalent.

The policy name, actions and ARNs are illustrative instances of the source's technique.
