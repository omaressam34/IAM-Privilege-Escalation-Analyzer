# Corpus changelog

Changes to scenario files or ground-truth labels, with the reason.

| Date | Change | Reason |
|------|--------|--------|
| 2026-12-24 | Initial corpus: scenarios 001–003 committed before any rule implementation. | Define ground truth before building the first rule. |
| 2026-12-24 | Added scenarios 004–009 (AssumeRole chains, trust / identity preconditions, account-root and public trust, conditional trust) before implementing the `PE-ASSUME-ROLE` rule. | Corpus-first: define ground truth for multi-hop AssumeRole paths before writing code. |
