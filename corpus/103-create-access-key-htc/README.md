# 103 — CreateAccessKey (Hacking The Cloud transcription)

**Ground truth: escalation** (`user:frank` → `user:admin-user`, `PE-CREATE-ACCESS-KEY`).

**Provenance:** [Hacking The Cloud — AWS IAM Privilege Escalation Techniques, section `iam:CreateAccessKey`](https://hackingthe.cloud/aws/exploitation/iam_privilege_escalation/#iamcreateaccesskey) (accessed 2026-12-24).

The source describes the technique as: with `iam:CreateAccessKey`, "an adversary can create an IAM Access Key and Secret Access Key for other users. This would allow them to create credentials for more privileged users and have access to their privileges."

Transcription into the snapshot format:

- `user/admin-user` is admin-equivalent.
- `user/frank` may `iam:CreateAccessKey` on `admin-user`'s ARN, so Frank can create an access key for the admin user and use those credentials.

User names and the concrete resource ARN are illustrative instances of the source's technique.
