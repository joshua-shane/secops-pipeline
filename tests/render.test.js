/**
 * Rendering: table, json, markdown (the PR-comment body). The markdown must
 * carry the summary line and the violations grouped by rule, so a reviewer
 * reading the PR comment sees WHAT failed, not just THAT it failed.
 */
import test from "node:test";
import assert from "node:assert/strict";
import * as fs from "node:fs";
import { runCli, runCliRaw, makeTmp, FIXTURES, PASS_FILES, STRICT_FILES } from "./helpers.mjs";

test("table output renders verdict, stage matrix, severity line and violations", () => {
  const r = runCli(["check", ...STRICT_FILES, "--policy", FIXTURES.strictPolicy]);
  assert.equal(r.status, 1);
  assert.match(r.stdout, /secops-pipeline gate verdict/);
  assert.match(r.stdout, /FAIL — \d+ policy violation\(s\)/);
  assert.match(r.stdout, /STAGE\s+STATUS\s+TOOL/);
  assert.match(r.stdout, /container\s+ok\s+trivy/);
  assert.match(r.stdout, /findings \(after suppression\): 2 critical\s+3 high/);
  assert.match(r.stdout, /violations \(\d+\)/);
  assert.match(r.stdout, /\[fail-on-severity\]/);
  assert.match(r.stdout, /rules evaluated: fail-on-severity, require-sbom/);
});

test("--no-color output contains no ANSI escapes; default piped output neither", () => {
  const r = runCli(["check", ...PASS_FILES, "--policy", FIXTURES.passPolicy]);
  assert.ok(!r.stdout.includes("\u001b["), "no escape sequences with --no-color");
  const raw = runCliRaw(["check", ...PASS_FILES, "--policy", FIXTURES.passPolicy]);
  assert.ok(!raw.stdout.includes("\u001b["), "piped output stays plain too");
});

test("json format emits a parseable verdict with stable fields", () => {
  const r = runCli(["check", ...STRICT_FILES, "--policy", FIXTURES.strictPolicy, "--format", "json"]);
  const v = JSON.parse(r.stdout);
  assert.equal(v.exitCode, 1);
  assert.equal(v.verdict, "fail");
  assert.ok(Array.isArray(v.violations) && v.violations.length > 0);
  assert.ok(v.summary && typeof v.summary.total === "number");
  assert.ok(Object.keys(v.summary.bySeverity).sort().join(",") === "critical,high,info,low,medium");
  assert.ok(Array.isArray(v.findings) && v.findings.length > 0);
});

test("markdown output includes the summary and rule-grouped findings — the PR-comment body", () => {
  const tmp = makeTmp();
  try {
    const out = tmp.dir + "/gate-summary.md";
    // Deliberately omit the SBOM: violations then span TWO rules (5x fail-on-severity + 1x require-sbom),
    // which is what makes the grouping assertion meaningful.
    const r = runCli([
      "check",
      FIXTURES.hotspotSastSarif, FIXTURES.hitSecretsSarif, FIXTURES.trivyContainer,
      "--policy", FIXTURES.strictPolicy, "--format", "md", "--output", out,
    ]);
    assert.equal(r.status, 1, "the verdict exit code survives rendering to a file");
    const md = fs.readFileSync(out, "utf8");
    assert.match(md, /^## ❌ secops-pipeline — Policy violated$/m);
    assert.match(md, /\| Stage \| Status \| Tool \| Notes \|/);
    assert.match(md, /\| container \| ✅ ok \| trivy \|/);
    assert.match(md, /Findings after suppression: \*\*2 critical · 2 high/);
    assert.match(md, /### Violations \(\d+\)/);
    // Grouped: violations sorted so all rows of one rule form a block
    const rules = [...md.matchAll(/\| (?:critical|high|medium|low|info) \| `([^`]+)` \|/g)].map((m) => m[1]);
    assert.ok(rules.length > 1);
    const runs = rules.filter((x, i) => i > 0 && x !== rules[i - 1]).map((x) => x);
    assert.equal(new Set(rules).size, 1 + runs.length, "each rule appears in exactly one contiguous block");
    assert.match(md, /fails closed rather than passing silently/);
  } finally {
    tmp.rm();
  }
});

test("markdown for a passing verdict shows the pass heading", () => {
  const r = runCli(["check", ...PASS_FILES, "--policy", FIXTURES.passPolicy, "--format", "md"]);
  assert.equal(r.status, 0);
  assert.match(r.stdout, /✅ secops-pipeline — Policy satisfied/);
});

test("quiet mode trims the violation list but keeps the verdict", () => {
  const q = runCli(["check", ...STRICT_FILES, "--policy", FIXTURES.strictPolicy, "--quiet"]);
  assert.equal(q.status, 1);
  assert.match(q.stdout, /FAIL —/);
  const full = runCli(["check", ...STRICT_FILES, "--policy", FIXTURES.strictPolicy]);
  assert.ok(q.stdout.length < full.stdout.length, "quiet is strictly shorter");
});
