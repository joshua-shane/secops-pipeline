# Changelog

All notable changes to secops-pipeline are documented here. The format
follows Keep a Changelog; the project adheres to Semantic Versioning.

## [0.1.0] - 2026-12-10

First release.

### Added

- `init` — writes caller + reusable GitHub Actions security workflows,
  starter `policy.json`, schema copy, `SECURITY.md`, optional git hooks;
  refuses to overwrite without `--force`.
- `check` / `gate` — fail-closed policy evaluation over SARIF 2.1.0,
  CycloneDX JSON, trivy JSON, grype JSON, npm audit JSON and the project's
  own normalised reports; table/JSON/markdown renderers with a PR-comment
  markdown shape (summary + rule-grouped findings).
- `policy.json` with nine schema-validated rules: `fail-on-severity`,
  `allow` (mandatory reason + expiry; expired entries are violations),
  `require-stages`, `require-sbom`, `require-signed`, `max-findings`,
  `max-transitive-findings`, `block-new-findings` (delta gating against a
  baseline file), `min-scanned`.
- `run` — local stage execution with tool detection; a missing tool yields a
  NOT-RUN report and a non-zero gate verdict, never a silent pass.
- `explain`, `docs --write/--check` (generated, drift-proof rule reference),
  `lint-workflows` (structural GitHub Actions YAML lint, including the
  `on:` boolean trap; prefers actionlint when installed and reports when it
  isn't).
- Workflow templates with least-privilege `permissions` per job and pinned
  action versions; gate trusts tool output, never exit codes.
- Offline test suite (95 tests, `node:test`) including fail-closed,
  fixture-exit-code scenarios and a repo-wide credential-literal scan.
- CI: typecheck + build + tests on Node 20.x and 22.x, template self-lint,
  docs-freshness check, recorded-fixture exit-code matrix.

### Known limitations

See the Roadmap section of the README (SPDX reader, govulncheck/pip-audit
readers, SARIF output, signature verification).
