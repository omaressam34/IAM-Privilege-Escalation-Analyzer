# 143 — PassRole to an admin role via Data Pipeline without ActivatePipeline

**Ground truth: no escalation.**

- `user/alice` may call `iam:PassRole` on `role/datapipeline-admin`, `datapipeline:CreatePipeline`, and `datapipeline:PutPipelineDefinition`.
- The role is admin-equivalent and trusts `datapipeline.amazonaws.com`.
- Alice cannot activate the pipeline (`datapipeline:ActivatePipeline` is not allowed).

An inactive pipeline definition with the passed role does not execute; the missing activation step is implicitly denied and the chain is disqualified.
