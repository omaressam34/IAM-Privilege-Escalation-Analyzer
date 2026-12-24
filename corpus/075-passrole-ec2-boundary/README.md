# 075 — Permission boundary blocks ec2:RunInstances

**Ground truth: no escalation.**

- `user/erin` has inline allows for `iam:PassRole` on `role/ec2-admin` and `ec2:RunInstances` on `*`.
- Her permission boundary allows only `iam:PassRole`.

The boundary filters out the `ec2:RunInstances` allow, so the launch step is DENY and the candidate is dropped.
