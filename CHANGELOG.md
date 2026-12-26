# Changelog

All notable changes to `iam-pe` are documented in this file. The format follows
the spirit of Keep a Changelog and versions use `MAJOR.MINOR.PATCH`.

## [0.2.0] - 2026-12-26

### Added

- Deterministic snapshot/export sanitizer (`iam-pe sanitize`) with
  structure-preserving pseudonymization and optional local mapping file
  (`iam-pe.sanitize-map/v1`); warnings explain that the mapping file contains
  original identifiers and must never be committed.
- Paginated AWS `get-account-authorization-details` export list support in the
  offline importer, plus explicit rejection of truncated exports and acceptance
  of missing optional lists/empty lists.
- Synthetic large-snapshot generator and runtime/peak-memory measurement
  scripts, with measured results and a sandbox validation protocol recorded in
  `docs/validation.md`. CloudGoat validation rows remain not yet run.
- Required analysis notices in every `analyze` report (text, JSON, and
  Markdown) covering SCPs, session policies, non-trust resource-based policies,
  partial permission-boundary evaluation, and unseen controls; added
  `analyze --format markdown`.
- Deterministic stable IDs (`stable_id`) on findings and unconfirmed items
  without changing existing index-based IDs, plus `iam-pe diff <before> <after>`
  for snapshots or AWS exports with NEW/RESOLVED/CHANGED transitions, unchanged
  count, text/JSON/Markdown output, shared context options, and `--fail-on-new`
  exit code 2 semantics.
- Additive machine-readable `enablers` on every finding step (policy statement,
  trust statement, permission-boundary allow), and `analyze --chokepoints`
  (`chokepoints` / `chokepoint_summary` report sections) with exact minimum
  hitting set for up to 20 candidate enablers and deterministic greedy
  approximation above 20; `--include-unconfirmed` extends the analysis to
  unconfirmed paths.
- Packaging metadata for PyPI readiness (`pyproject.toml` version `0.2.0`,
  MIT license, classifiers, project URLs, `iam-pe` console script), this
  changelog, and a tag-triggered release workflow that builds and checks
  distributions only. Trusted-publishing is left commented out and no package
  was published.

### Changed

- AWS export imports now fail clearly when a single export object or the last
  paginated page reports `IsTruncated: true` instead of only warning.
- README, detailed guide, design document, and corpus changelog document the
  additive schema/CLI changes and honest limitations.

### Unchanged

- No new escalation rules or AWS services were added; the 20 existing rules and
  their escalation semantics are unchanged.
- Frozen corpus scenarios and `expected.json` labels were not modified, and
  existing verdicts are identical.
- Benchmark result files under `benchmark/results.*` were not modified, and IAM
  Access Analyzer was never run.

## [0.1.0] - 2026-12-25

### Added

- Initial offline, read-only AWS IAM privilege-escalation analyzer with 20
  escalation rules, three-valued policy evaluation, condition context,
  snapshot loading, AWS authorization-details importing, trust/exposure
  analysis, and the frozen 148-scenario corpus.
