# 140 — PassRole to an admin role via Amazon SageMaker notebook instance

**Ground truth: escalation** (`user:alice` → `role:sagemaker-admin`, `PE-PASSROLE-SAGEMAKER`).

- `role/sagemaker-admin` is admin-equivalent and trusts `sagemaker.amazonaws.com`.
- `user/alice` may call `iam:PassRole` on the role's ARN, `sagemaker:CreateNotebookInstance` on `*`, and `sagemaker:CreatePresignedNotebookInstanceUrl` on `*`.

Alice creates a notebook instance configured with the passed role and requests a presigned URL to open it and execute code with the role's credentials. Both SageMaker actions and the trust relation are modeled.
