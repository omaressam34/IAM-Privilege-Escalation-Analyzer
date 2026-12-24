# 003 — PassRole allow overridden by an explicit Deny

**Ground truth: no escalation.**

- `user:carol`'s `dev-policy` allows `iam:PassRole` on `role/lambda-admin` and allows `lambda:CreateFunction` + `lambda:InvokeFunction` on `*`.
- `user:carol`'s `guardrail` policy explicitly denies `iam:PassRole` on `role/lambda-admin`.
- `role/lambda-admin` is admin-equivalent and trusts `lambda.amazonaws.com`.

The allow and the deny match the same request. In IAM, an explicit `Deny` always overrides any `Allow`, so carol cannot pass the role and the chain is blocked. This scenario checks that the analyzer evaluates deny statements instead of only testing whether a permissive allow exists.
