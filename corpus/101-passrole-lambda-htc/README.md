# 101 — PassRole + Lambda CreateFunction/InvokeFunction (Hacking The Cloud transcription)

**Ground truth: escalation** (`user:dave` → `role:lambda-admin`, `PE-PASSROLE-LAMBDA`).

**Provenance:** [Hacking The Cloud — AWS IAM Privilege Escalation Techniques, section `iam:PassRole, lambda:CreateFunction, lambda:InvokeFunction`](https://hackingthe.cloud/aws/exploitation/iam_privilege_escalation/#iampassrole-lambdacreatefunction-lambdainvokefunction) (accessed 2026-12-24).

The source describes the technique as: with `iam:PassRole`, `lambda:CreateFunction` and `lambda:InvokeFunction`, "an adversary can create a new Lambda function and pass an existing role to it. They can then invoke the function allowing them access to the privileges of the role associated with the function. ... unless the adversary can create a role, they must use an already existing role that can be assumed by Lambda."

Transcription into the snapshot format:

- `role/lambda-admin` is admin-equivalent and trusts `lambda.amazonaws.com`.
- `user/dave` may `iam:PassRole` on `lambda-admin`'s ARN and may `lambda:CreateFunction` and `lambda:InvokeFunction` on the account's function ARNs (`arn:aws:lambda:us-east-1:111122223333:function:*`).

Role and user names and the concrete resource ARNs are illustrative instances of the source's technique.
