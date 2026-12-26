# 141 — PassRole to an admin role via SageMaker without presigned URL permission

**Ground truth: no escalation.**

- `user/alice` may call `iam:PassRole` on `role/sagemaker-admin` and `sagemaker:CreateNotebookInstance` on `*`.
- The role is admin-equivalent and trusts `sagemaker.amazonaws.com`.
- Alice lacks `sagemaker:CreatePresignedNotebookInstanceUrl`.

Creating the notebook instance alone does not let Alice open the notebook and run code with the passed role, so the missing presigned-URL step is implicitly denied and the chain is disqualified.
