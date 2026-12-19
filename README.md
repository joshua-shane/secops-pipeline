<img src="assets/header.svg" width="100%" alt="secops-pipeline by Joshua Shane — Cybersecurity x Fintech"/>

# secops-pipeline

[![CI](https://github.com/joshua-shane/secops-pipeline/actions/workflows/ci.yml/badge.svg)](https://github.com/joshua-shane/secops-pipeline/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

Reusable GitHub Actions security pipeline + a local, fail-closed policy gate:
one `policy.json` turns SARIF / CycloneDX / trivy / grype / npm-audit output
into a merge-blocking verdict — reproducible on your laptop before CI is.

```
secops-pipeline check reports/*.json --policy policy.json   # exit 0 / 1 / 2
```

## What it does

- **Reads tool output, not exit codes.** A scanner that exits 0 while
  reporting a critical finding still fails the gate; a scanner that crashes
  but wrote a parseable report is still evaluated. Unparseable or absent
  output makes the verdict *unauditable* (exit 2) — never green.
- **Normalises five report formats** (SARIF 2.1.0, CycloneDX JSON, trivy
  JSON, grype JSON, npm audit JSON) plus its own normalised JSON into one
  finding model, so nine policy rules work uniformly across all of them.
- **Evaluates one policy object** (`policy.json`, schema-validated at load):
  severity thresholds, expiring allowlists, required stages, SBOM/signature
  presence, finding caps, per-stage minimum scan volume, and a **delta gate**
  against a baseline — the pragmatic rule for brownfield repos.
- **Ships GitHub Actions templates** — a caller workflow + a reusable
  workflow (secrets, deps, SAST, container, IaC, SBOM, gate, PR comment)
  with least-privilege `permissions` per job and pinned action versions.
- **Runs stages locally** (`run`) by *detecting* which scanners exist, and
  lints its own workflow YAML structurally, including the YAML-1.1 `on:`
  → `true` quoting trap.
- Zero runtime dependencies, Node ≥ 20, works offline against recorded
  report files.

## What it does NOT do

- **It is not a scanner.** It orchestrates and gates third-party scanners
  (gitleaks, semgrep, trivy, grype, npm audit, …). Their coverage, rules and
  false positives/negatives are theirs; the gate inherits them. A finding no
  scanner knows about is invisible to secops-pipeline.
- **An absent tool makes the gate conservative, not informative.** When no
  scanner is installed the stage reports NOT-RUN and the gate blocks — but
  that says "nothing was checked", not "nothing was found". Install the
  tools to get real signal.
- **It does not verify signatures cryptographically.** `require-signed`
  checks that an attestation with a signature field exists; actually
  verifying cosign/sigstore cryptography is cosign's job.
- **A passing pipeline is not a security review.** It is an automated gate
  against known, scanner-visible regressions at one moment in time. It
  implies **no compliance attestation** (SOC 2, ISO 27001, Executive Order
  14028, or anything else) and should not be cited as one.

## Fail-closed design — why it matters

A gate that passes on missing data is *worse than no gate*: teams stop
reading green. Every path where evidence is unavailable therefore exits
non-zero, loudly:

| Situation | Behaviour |
|---|---|
| Scanner not installed | stage report `NOT-RUN` → `require-stages` violation → **exit 2** |
| Report unparseable / unreadable | verdict unauditable → **exit 2** (`report-unreadable`) |
| No report files at all | refuses to evaluate → **exit 2** |
| Required baseline missing/unreadable | delta unmeasurable → **exit 2** |
| Policy violates its own schema | load error with actionable hints → **exit 2** |
| Allowlist entry expired | suppression ends **and** the expiry is itself a violation → **exit 1** |
| Stage ran, tool exited 0, report empty | legitimate `ok` with zero findings → can pass |

The one override, `--allow-missing`, downgrades NOT-RUN/unreadable stages to
**logged warnings** — it must be passed explicitly (the templates default it
off) and the verdict prints what it suppressed, so the weakened check stays
visible in the PR comment. Exit code 2 is deliberately distinct from 1:
"policy violated" vs "we could not audit anything" — triage differs.

This behaviour is enforced by dedicated tests, not comments: see
`tests/fail-closed.test.js` (11 tests) and the CI fixture-exit-code matrix.

## Quick start

```bash
npm install -g secops-pipeline          # or npx --yes secops-pipeline

secops-pipeline init --dir /path/to/repo --hooks
# commits: .github/workflows/security.yml + security-reusable.yml,
#          policy.json, policy.schema.json, SECURITY.md, .githooks/*

# later, on a branch with recorded reports (e.g. downloaded CI artifacts):
secops-pipeline gate ./secops-reports --policy policy.json --baseline baseline.json
```

## Real output

All of the following is pasted verbatim from `secops-pipeline 0.1.0` on
Windows/Node 24, using the fixtures in `examples/` (synthetic recorded tool
output — no network, no Docker). The four `check` runs below are exactly the
four scenarios CI re-asserts.

### `init` (fresh temp copy of `examples/demo-repo`)

```text
$ node dist/cli.js init --dir <tmp>/demo-copy --no-color
secops-pipeline init — C:\Users\JOSHUA~1\AppData\Local\Temp\demo-copy
  + created    .github\workflows\security.yml (35 lines)
  + created    .github\workflows\security-reusable.yml (292 lines)
  + created    policy.json (33 lines)
  + created    policy.schema.json (153 lines)
  + created    .github\secops\policy.schema.json (153 lines)
  + created    SECURITY.md (30 lines)
  lint warning: .github\workflows\security-reusable.yml: job "secrets": "actions/checkout@v4.2.2" uses a mutable tag; a full commit SHA is stronger
  lint warning: .github\workflows\security-reusable.yml: job "secrets": "actions/upload-artifact@v4.4.3" uses a mutable tag; a full commit SHA is stronger
  ... 18 more identical mutable-tag warnings (tags are pinned; full SHAs stronger) ...

Next: commit the files, then tune policy.json (schema copy written as policy.schema.json).
(exit 0)
```

Re-running without `--force` reports `= skipped … exists — use --force` for
every file and leaves user edits untouched.

### Scenario A — policy satisfied → exit 0

```text
$ node dist/cli.js check examples/reports/secrets.gitleaks.clean.sarif.json examples/reports/deps.npm-audit.secops.json examples/reports/sast.semgrep.clean.sarif.json examples/reports/attestation.provenance.json --policy examples/policies/pass.policy.json --no-color
secops-pipeline gate verdict
  PASS — policy satisfied

  STAGE    STATUS    TOOL
  ───────  ────────  ────────
  deps     ok        npm
  sast     ok        semgrep
  secrets  ok        gitleaks

  findings (after suppression): 0 critical  0 high  0 medium  1 low  1 info   allowed: 0   new vs baseline: 0
  artifacts: sbom=absent  signed=present

  ! 1 allow entry suppressing findings (each expires)

  rules evaluated: fail-on-severity, require-stages, require-signed, min-scanned, allow
(exit 0)
```

### Scenario B — findings at/above threshold → exit 1

```text
$ node dist/cli.js check examples/reports/sast.semgrep.sarif.json examples/reports/secrets.gitleaks.hit.sarif.json examples/reports/container.trivy.json examples/reports/sbom.cdx.json --policy examples/policies/strict.policy.json --no-color
secops-pipeline gate verdict
  FAIL — 5 policy violation(s)

  STAGE      STATUS    TOOL
  ─────────  ────────  ─────────
  container  ok        trivy
  deps       ok        cyclonedx
  sast       ok        semgrep
  secrets    ok        gitleaks

  findings (after suppression): 2 critical  3 high  2 medium  2 low  2 info   allowed: 0   new vs baseline: 0
  artifacts: sbom=present  signed=absent

  violations (5)
   • [fail-on-severity] CRITICAL sast/python.lang.security.audit.subprocess-shell-true.subprocess-shell-true at src/report.py:42 >= threshold "high"
      subprocess call with shell=True approved: user input reaches a shell command, enabling command injection
   • [fail-on-severity] HIGH secrets/generic-api-key at .env.example:4 >= threshold "high"
      Detected generic API key in .env (secret redacted by gitleaks: REPLACE_ME_NOT_A_REAL_TOKEN)
   • [fail-on-severity] CRITICAL container/CVE-2024-1234 at registry.local/app:1.2.3/libssl3 >= threshold "high"
      libssl3@3.0.2-1build1: Buffer overflow in X.509 name checking in OpenSSL
   • [fail-on-severity] HIGH container/CVE-2023-9999 at registry.local/app:1.2.3/zlib1g >= threshold "high"
      zlib1g@1.2.13.dfsg-1: Heap buffer overflow in zlib minizip component
   • [fail-on-severity] HIGH deps/GHSA-jq35-89cj-jx84 at express >= threshold "high"
      express: Express open redirect in res.location() with protocol-relative URLs (synthetic fixture).

  rules evaluated: fail-on-severity, require-sbom
(exit 1)
```

### Scenario C — expired allowlist entry → exit 1

```text
$ node dist/cli.js check examples/reports/container.trivy.json --policy examples/policies/expired-allow.policy.json --no-color
secops-pipeline gate verdict
  FAIL — 2 policy violation(s)

  STAGE      STATUS    TOOL
  ─────────  ────────  ─────
  container  ok        trivy

  findings (after suppression): 1 critical  1 high  0 medium  1 low  1 info   allowed: 0   new vs baseline: 0
  artifacts: sbom=absent  signed=absent

  violations (2)
   • [fail-on-severity] CRITICAL container/CVE-2024-1234 at registry.local/app:1.2.3/libssl3 >= threshold "critical"
      libssl3@3.0.2-1build1: Buffer overflow in X.509 name checking in OpenSSL
   • [allow-expired] allow entry "CVE-2024-1234" expired 2025-06-01 — original reason: "waiting for upstream base-image rebuild, tracked in SEC-201"
      Expired exceptions are findings, not silence. Renew (new expiry + still-true reason) or fix.

  rules evaluated: fail-on-severity, allow
(exit 1)
```

### Scenario D — new findings vs baseline → exit 1

```text
$ node dist/cli.js check examples/reports/deps.npm-audit.vulns.json --policy examples/policies/delta.policy.json --baseline examples/baselines/inherited.baseline.json --no-color
secops-pipeline gate verdict
  FAIL — 1 policy violation(s)

  STAGE  STATUS    TOOL
  ─────  ────────  ─────────
  deps   ok        npm-audit

  findings (after suppression): 1 critical  1 high  0 medium  1 low  0 info   allowed: 0   new vs baseline: 1
  artifacts: sbom=absent  signed=absent

  violations (1)
   • [block-new-findings] NEW CRITICAL deps/GHSA-xvch-5gv4-984h not in baseline inherited.baseline.json
      minimist (inherited findings would not appear here)

  rules evaluated: block-new-findings
(exit 1)
```

### `gate` with a genuinely missing scanner (live, this machine)

`run` probes for trivy/checkov, finds neither, writes a NOT-RUN report; the
gate then blocks with exit 2:

```text
$ node dist/cli.js run secrets iac --dir examples/demo-repo --out-dir /tmp/live-reports --no-color
secops-pipeline run — dir D:\projects\secops-pipeline\examples\demo-repo -> reports C:\Users\JOSHUA~1\AppData\Local\Temp\live-reports
  secrets    ok       secretguard
  iac        NOT-RUN  none  — none of trivy / checkov found on PATH

reports in C:\Users\JOSHUA~1\AppData\Local\Temp\live-reports
1 stage(s) did not produce an ok report — the gate will fail closed on them unless --allow-missing is set.
(exit 1)

$ node dist/cli.js gate /tmp/live-reports --policy <policy requiring iac> --no-color
secops-pipeline gate verdict
  ERROR — result not auditable (1 blocking issue(s))

  STAGE    STATUS    TOOL
  ──────── ────────  ───────────
  iac      NOT-RUN   none         none of trivy / checkov found on PATH
  secrets  ok        secretguard

  violations (1)
   • [require-stages] required stage "iac" was not-run (none of trivy / checkov found on PATH)
      Fail-closed: a stage that did not run is not a stage that passed. Install the tool or pass --allow-missing explicitly.

  rules evaluated: require-stages
(exit 2)
```

## Commands

| Command | Purpose |
|---|---|
| `init [--dir T] [--force] [--hooks]` | Write workflows, starter policy, schema, SECURITY.md; refuses overwrite without `--force` |
| `check <reports…> --policy F` | Evaluate policy against explicit report files |
| `gate <dir…> --policy F [--baseline B] [--write-baseline O]` | Evaluate against every file in a reports directory; discovers SBOM/attestation evidence |
| `run <stages…> [--dir D] [--out-dir O] [--image I] [--docker]` | Execute stages locally with tool detection (offline-safe: absent tools ⇒ NOT-RUN) |
| `explain [rule]` | Rule catalogue — what each policy rule means, when it fails |
| `docs [--write\|--check]` | Regenerate / staleness-check `docs/POLICY.md` + `docs/WORKFLOWS.md` |
| `lint-workflows <files…> [--actionlint]` | Structural Actions-YAML lint (uses this repo's own linter) |

Shared gate flags: `--baseline`, `--fail-on <sev>`, `--allow-missing`,
`--format table|json|md`, `--output FILE`, `--quiet`, `--no-color`.

## policy.json reference

Schema: [`schema/policy.schema.json`](schema/policy.schema.json) — every
policy is validated at load; unknown keys are **rejected**, not ignored.
Full per-rule docs are generated into [`docs/POLICY.md`](docs/POLICY.md)
(`npm run docs:generate`).

| Rule | Required fields | Optional | What fails it | Exit |
|---|---|---|---|---|
| `fail-on-severity` | `severity` | — | any non-allowed finding at/above `severity` | 1 |
| `allow` | `id`, `reason`, `expires` | `stage` | the entry itself once `expires` has passed (expired entries stop suppressing *and* become violations); `id` supports `prefix*` | 1 |
| `require-stages` | `stages[]` | — | a named stage has no report or a non-`ok` one | **2** |
| `require-sbom` | — | `format`: any\|cyclonedx\|spdx | no parseable SBOM artifact | 1 |
| `require-signed` | — | `signer` | no attestation declaring a signature (presence check only) | 1 |
| `max-findings` | `severity`, `max` | `stage` | more than `max` non-allowed findings at exactly that severity | 1 |
| `max-transitive-findings` | `severity`, `max` | — | more than `max` transitive findings at/above severity | 1 |
| `block-new-findings` | `severity` | `maxNew` (0) | findings whose fingerprint is absent from the baseline; **no baseline ⇒ exit 2** | 1 / **2** |
| `min-scanned` | `stage`, `min` | — | stage report scanned fewer than `min` resources (or didn't say) | 1 |

Top level: `version` (must be `1`), `metadata{name,owner,notes}`,
`rules[≥1]`. Example: [`examples/policies/pass.policy.json`](examples/policies/pass.policy.json).

## Stage matrix (`run`)

| Stage | Tools probed, in order | Output consumed | Absent tools |
|---|---|---|---|
| `secrets` | gitleaks → secretguard → trivy | SARIF 2.1.0 / trivy JSON | NOT-RUN report |
| `deps` | npm (needs lockfile) → pip-audit → govulncheck → trivy | npm-audit / trivy / normalised JSON | NOT-RUN report |
| `sast` | semgrep → trivy | SARIF / trivy JSON | NOT-RUN report |
| `container` | trivy → grype | trivy / grype JSON | NOT-RUN report |
| `iac` | trivy → checkov | trivy JSON | NOT-RUN report |
| `policy` | internal | normalised reports | — |

## Exit codes

| Code | Meaning |
|---|---|
| 0 | policy satisfied |
| 1 | policy violated |
| 2 | usage error **or unauditable result** — missing tool, unparseable/absent report, unreadable baseline, invalid policy |

## How this compares to just using Dependabot + code scanning + zizmor + StepSecurity

Those are excellent, and this project deliberately reuses their outputs
(SARIF) rather than competing with them:

- **Dependabot** alerts + auto-PRs on *known* dependency vulns, on GitHub's
  cadence. It has no concept of *your* repo-specific allowance policy, and
  its alerts don't compose with your SAST/container results in one verdict.
- **GitHub code scanning** (Code QL or SARIF uploads) shows findings as
  annotations/alerts; merge-blocking needs branch-protection rules that only
  see alert severity, not deltas against a baseline or expiring exceptions.
- **zizmor** and **actionlint** lint workflow YAML (this repo runs its own
  structural subset of those checks and prefers actionlint when installed —
  note: actionlint is *not installed on the author's machine*, so local
  captures come from the built-in structural linter only, and the CI step
  says so explicitly rather than pretending otherwise).
- **StepSecurity** and similar hardening apps automate runner/tool supply-chain
  posture (pinned actions, protected branches) — a different layer; nothing
  here conflicts with them.

**The concrete niche for secops-pipeline**, honestly: the tools above give
you five streams of findings and three dashboards. This gives you **one
policy object** that consumes all of them (SARIF/CycloneDX/trivy/grype/npm-audit),
**delta-based gating** (`block-new-findings` against a committed baseline —
adopt security on an old repo without a false-green threshold or a 900-finding
wall), **expiring allowlist entries** with mandatory reasons, and a gate
**reproducible locally before merge** (`npx secops-pipeline gate …` in the
same terminal, no repo access needed). If you only want dependency alerts,
Dependabot alone is less work. If you want one auditable merge verdict across
several scanner families with your own deferral rules, that's this.

## Development

Requires Node ≥ 20 (`engines`). Zero runtime dependencies; dev deps are
TypeScript + @types/node only.

```bash
npm install
npm run typecheck     # tsc --noEmit
npm run build         # -> dist/
npm test              # build + node scripts/run-tests.mjs (node:test, fully offline)
npm run docs:generate # regenerate docs/POLICY.md + docs/WORKFLOWS.md
npm run docs:check    # CI asserts they are current
```

Tests never touch the network, Docker, or git: they spawn the built CLI
against the recorded fixtures in `examples/` and unit-test the readers,
linter and renderer through `dist/`. The CI workflow additionally asserts,
per recorded fixture scenario, that `check` still returns exit 0/1/1/1 and
the fail-closed gate returns exit 2 — a regression that made the gate
greener would fail the build even if every unit test still passed.

Layout: `src/` TypeScript CLI; `schema/` policy JSON Schema;
`templates/workflows/` Actions YAML; `examples/` recorded fixtures
(reports, policies, baselines, demo-repo); `tests/` node:test suites;
`scripts/run-tests.mjs` enumerates test files explicitly (Node 20 has no
runner glob support).

## Roadmap (cut from 0.1.0, not stubbed)

- Standalone `render` command (re-render a stored verdict JSON; md output
  already exists via `check --format md`).
- SPDX 2.3 BOM reader (currently routed through the CycloneDX SBOM shape
  detection only for `SPDXID`-bearing documents).
- govulncheck and pip-audit JSON readers (templates run them; their output
  is not normalised yet — the stages fall back to trivy/npm as probed).
- SARIF *output* generation (upload-ready), signature *verification* via a
  cosign shim, and Dependabot-alert ingestion.
- `docs --init`-style first-run scaffolding and a PR-body delta summary
  (changes vs baseline) in the PR-comment job.

## License

MIT — see [LICENSE](LICENSE).
