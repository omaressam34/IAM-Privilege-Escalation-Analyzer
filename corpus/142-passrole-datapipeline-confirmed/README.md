# 142 — PassRole to an admin role via AWS Data Pipeline

**Ground truth: escalation** (`user:alice` → `role:datapipeline-admin`, `PE-PASSROLE-DATA-PIPELINE`).

- `role/datapipeline-admin` is admin-equivalent and trusts `datapipeline.amazonaws.com`.
- `user/alice` may call `iam:PassRole` on the role's ARN, `datapipeline:CreatePipeline`, `datapipeline:PutPipelineDefinition`, and `datapipeline:ActivatePipeline` on `*`.

Alice creates a pipeline, defines activities that execute with the passed role, and activates the pipeline so those activities run with the role's credentials.
