# 086 — Permission boundary blocks lambda:InvokeFunction

**Ground truth: no escalation.**

- `user/erin` has inline allows for `lambda:UpdateFunctionCode` and `lambda:InvokeFunction` on the function.
- Her permission boundary allows only `lambda:UpdateFunctionCode`.

The boundary filters out the invoke allow, so the invoke step is DENY and the candidate is dropped.
