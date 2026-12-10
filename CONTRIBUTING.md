# Contributing

Thank you for helping make the gate sturdier.

## Ground rules

- **Fail-closed is the contract.** Any change that would let a verdict exit 0
  on absent, unparseable, or unauditable evidence will be rejected, full
  stop. The explicit override is `--allow-missing`, and it must keep logging
  what it downgraded.
- **Never commit credential-shaped literals.** GitHub Push Protection blocks
  them (`ghp_…`, `AKIA…`, `sk_live_…`, `npm_…`, PEM headers) — in fixtures,
  examples and docs alike. Use `REPLACE_ME_NOT_A_REAL_TOKEN`. The test suite
  enforces this repo-wide (`tests/credentials.test.js`); build synthetic
  values with runtime concatenation when a test must produce one.
- **Tests run offline.** No network, no Docker, no git in `tests/`. New tool
  formats need a recorded fixture under `examples/reports/`.
- **Generated docs are generated.** After touching the schema or the rule
  catalogue, run `npm run docs:generate` and commit `docs/` — CI checks
  staleness.

## Workflow

1. Fork, branch from `main`.
2. `npm install && npm test` must be green before you open a PR
   (Node 20 and 22 — both run in CI).
3. `npm run typecheck` stays at zero errors; fixes belong at the cause, not
   in casts.
4. New behaviour ⇒ new tests. A safety-relevant change without a fail-closed
   test will not be merged.
5. Keep the public CLI surface honest: update `--help`, README tables, and
   `docs/POLICY.md` in the same PR.

## Reporting issues

Security issues: please use GitHub private advisories
(https://github.com/joshua-shane/secops-pipeline/security/advisories/new),
not public issues.

## Adding a policy rule

Rules live in one place each: `src/types.ts` is not where they're declared —
add the `RuleType` + `RULE_DOCS` entry (`src/policy.ts`), the schema branch
(`schema/policy.schema.json`), the evaluator case (`src/engine.ts`), and a
scenario test. The docs regenerate from `RULE_DOCS`, so they cannot drift.
