/**
 * Workflow linter: the repo's own templates must pass; planted defects must
 * be caught. runActionlint must REPORT honestly when actionlint is absent
 * rather than pretending the check ran.
 */
import test from "node:test";
import assert from "node:assert/strict";
import { runCli, repoPath } from "./helpers.mjs";
import { lintWorkflowText, runActionlint } from "../dist/workflowlint.js";
import * as fs from "node:fs";

const OK_BASE = [
  'name: t',
  '"on":',
  '  push:',
  'concurrency:',
  '  group: g',
  'permissions:',
  '  contents: read',
  'jobs:',
  '  a:',
  '    runs-on: ubuntu-latest',
  '    steps:',
  '      - uses: actions/checkout@v4.2.2',
  "",
].join("\n");

const errorsOf = (text) => lintWorkflowText(text, "t.yml").filter((i) => i.severity === "error");

test("a well-formed minimal workflow produces zero errors", () => {
  assert.deepEqual(errorsOf(OK_BASE), []);
});

test("missing permissions block is an error", () => {
  const text = OK_BASE.replace(/^permissions:\n {2}contents: read\n/m, "");
  assert.ok(errorsOf(text).some((e) => /permissions/.test(e.message)));
});

test("security-events write at workflow ROOT is an error (must live on the SARIF job only)", () => {
  const text = OK_BASE.replace("  contents: read", "  contents: read\n  security-events: write");
  assert.ok(errorsOf(text).some((e) => /security-events: write belongs on the SARIF-upload jobs only/.test(e.message)));
});

test("unpinned action is an error; branch-pinned is an error", () => {
  assert.ok(errorsOf(OK_BASE.replace("@v4.2.2", "")).some((e) => /not pinned/.test(e.message)));
  assert.ok(errorsOf(OK_BASE.replace("@v4.2.2", "@main")).some((e) => /pins to a branch/.test(e.message)));
});

test("missing jobs block is an error; job without runs-on/steps are errors", () => {
  assert.ok(errorsOf('name: t\n"on":\n  push:\nconcurrency:\n  group: g\npermissions:\n  contents: read\n').some((e) => /missing jobs/.test(e.message)));
  const noSteps = OK_BASE.replace(/^ {6}- uses: .*\n/m, "");
  assert.ok(errorsOf(noSteps).some((e) => /missing steps/.test(e.message)));
});

test("embedded credential-shaped env value is rejected (placeholder values pass)", () => {
  // Built at runtime so this test FILE contains no credential-shaped literal:
  const fake = "ghp_" + "A".repeat(36);
  const bad = OK_BASE.replace(
    "      - uses: actions/checkout@v4.2.2",
    "      - uses: actions/checkout@v4.2.2\n        env:\n          FOO: " + fake,
  );
  assert.ok(errorsOf(bad).some((e) => /embedded credential material/.test(e.message)));
  const good = OK_BASE.replace(
    "      - uses: actions/checkout@v4.2.2",
    '      - uses: actions/checkout@v4.2.2\n        env:\n          FOO: REPLACE_ME_NOT_A_REAL_TOKEN\n          BAR: ${{ secrets.GITHUB_TOKEN }}',
  );
  assert.deepEqual(errorsOf(good), [], "placeholders and secrets refs must pass");
});

test("malformed YAML fails the lint with a parse error", () => {
  const issues = lintWorkflowText("jobs:\n\t- broken tabs\n", "bad.yml");
  assert.ok(issues.some((i) => i.severity === "error" && /YAML does not parse/.test(i.message)));
});

test("root that is not a mapping is rejected", () => {
  assert.ok(errorsOf("- just\n- a\n- list\n").some((e) => /root is not a mapping/.test(e.message)));
});

test("the repo's OWN templates lint with zero errors", () => {
  for (const f of ["templates/workflows/security.yml", "templates/workflows/security-reusable.yml"]) {
    const issues = lintWorkflowText(fs.readFileSync(repoPath(f), "utf8"), f);
    const errs = issues.filter((i) => i.severity === "error");
    assert.deepEqual(errs, [], `${f}: ${JSON.stringify(errs)}`);
  }
});

test("CLI: lint-workflows exits 0 on the templates, 1 on a defective file", () => {
  const ok = runCli(["lint-workflows", "templates/workflows/security.yml"]);
  assert.equal(ok.status, 0);
  assert.match(ok.stdout, /0 error\(s\)/);
  const bad = runCli(["lint-workflows", "tests/fixtures-unpinned.yml"]);
  assert.equal(bad.status, 1);
  assert.match(bad.stdout, /error: .*not pinned/);
});

test("actionlint status is reported honestly", () => {
  const r = runActionlint([]);
  assert.ok(typeof r.used === "boolean");
  if (!r.used) {
    assert.match(r.output, /not installed/);
    assert.equal(r.exitCode, 0, "absence of actionlint is reported, not faked as a pass");
  }
});
