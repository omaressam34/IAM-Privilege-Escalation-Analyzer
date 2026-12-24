# 079 — UpdateFunctionCode without lambda:InvokeFunction

**Ground truth: no escalation.**

- `user/carol` may call `lambda:UpdateFunctionCode` on the function, but has no `lambda:InvokeFunction` permission.
- The function has no trigger or event source in the snapshot that would invoke it automatically.

Without a way to invoke the replaced code, the chain cannot be completed in this model. The invoke step is DENY, so no edge is produced. (Existing triggers are not represented in the snapshot schema; see limitations.)
