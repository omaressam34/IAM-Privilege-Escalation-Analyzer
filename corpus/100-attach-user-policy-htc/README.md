# 100 — AttachUserPolicy (Hacking The Cloud transcription)

**Ground truth: escalation** (`user:carol` → `admin-equivalent`, `PE-ATTACH-POLICY`).

**Provenance:** [Hacking The Cloud — AWS IAM Privilege Escalation Techniques, section `iam:AttachUserPolicy`](https://hackingthe.cloud/aws/exploitation/iam_privilege_escalation/#iamattachuserpolicy) (accessed 2026-12-24).

The source describes the technique as: with `iam:AttachUserPolicy`, "an adversary can attach an IAM policy to an IAM user they have access to. This potentially includes policies such as AdministratorAccess, which would provide them ... administrator access to the AWS account."

Transcription into the snapshot format:

- `user/carol` has an inline allow for `iam:AttachUserPolicy` on her own user ARN.
- The snapshot includes the `AdministratorAccess` managed policy (`Allow * on *`), which Carol can attach to herself and become admin-equivalent.

The caller's user name and the inline policy are illustrative instances of the source's technique.
