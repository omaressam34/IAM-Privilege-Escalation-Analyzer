# 080 — lambda:InvokeFunction without lambda:UpdateFunctionCode

**Ground truth: no escalation.**

- `user/dave` may invoke the function, but cannot replace its code.

Invoking the existing code does not give dave the execution role's permissions. The update step is DENY, so no edge is produced.
