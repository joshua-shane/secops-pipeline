/**
 * FAIL-CLOSED behaviour — the core safety property.
 *
 * Invariants asserted here:
 *   1. A missing tool (NOT-RUN stage report) never yields exit 0 when the
 *      policy requires that stage; it yields exit 2 (unauditable).
 *   2. An unparseable or absent report file yields exit 2, never 0.
 *   3. A gate with NO evidence at all yields exit 2.
 *   4. An unmeasurable delta (rule needs a baseline, none loadable) exits 2.
 *   5. --allow-missing is the only way to downgrade these — and the downgrade
 *      is logged as a warning, so the pass is visible as conditional.
 */
import test from "node:test";
import assert from "node:assert/strict";
import { runCli, makeTmp, FIXTURES, PASS_FILES } from "./helpers.mjs";

test("missing tool: gate over the recorded NOT-RUN fixture exits 2 and says NOT-RUN", () => {
  const r = runCli(["gate", FIXTURES.notrunDir, "--policy", FIXTURES.passPolicy]);
  assert.notEqual(r.status, 0, "a stage that never ran must never exit 0");
  assert.equal(r.status, 2, "not-run + require-stages is UNAUDITABLE (exit 2), not a plain fail");
  assert.match(r.stdout, /NOT-RUN/);
  assert.match(r.stdout, /ERROR — result not auditable/);
  assert.match(r.stdout, /required stage "secrets" was not-run/);
  assert.match(r.stdout, /none of gitleaks \/ secretguard \/ trivy found on PATH/);
});

test("missing tool: the verdict status is 'error', and no PASS badge is rendered", () => {
  const r = runCli(["gate", FIXTURES.notrunDir, "--policy", FIXTURES.passPolicy, "--format", "json"]);
  const v = JSON.parse(r.stdout);
  assert.equal(v.exitCode, 2);
  assert.equal(v.verdict, "error");
  assert.ok(v.violations.some((x) => x.rule === "require-stages"));
});

test("absent report: check on a file that does not exist exits 2", () => {
  const r = runCli(["check", "examples/reports/nope.does-not-exist.json", "--policy", FIXTURES.passPolicy]);
  assert.equal(r.status, 2);
  assert.match(r.stderr, /input not found/);
});

test("absent evidence: check/gate with zero report files exits 2 (a gate with no evidence cannot pass)", () => {
  const a = runCli(["check", "--policy", FIXTURES.passPolicy]);
  assert.equal(a.status, 2);
  assert.match(a.stderr, /no report files given/);
  const tmp = makeTmp();
  try {
    const empty = tmp.dir;
    const b = runCli(["gate", empty, "--policy", FIXTURES.passPolicy]);
    assert.equal(b.status, 2, "empty reports dir must not exit 0");
    assert.match(b.stderr, /no report files given/);
  } finally {
    tmp.rm();
  }
});

test("unparseable report: a corrupt file makes the whole verdict unauditable (exit 2)", () => {
  const tmp = makeTmp();
  try {
    const dir = tmp.dir + "/reports";
    const corrupt = tmp.file("reports/broken.trivy.json", "{ this is not json at all");
    // Even when the corrupt file is the ONLY file:
    const r1 = runCli(["gate", dir, "--policy", FIXTURES.strictPolicy]);
    assert.equal(r1.status, 2, "corrupt input -> exit 2");
    assert.match(r1.stdout, /report-unreadable/);
    assert.match(r1.stdout, /ERROR — result not auditable/);
  } finally {
    tmp.rm();
  }
});

test("unparseable report mixed with healthy reports: still exit 2 — the gate cannot pass on partial evidence", () => {
  const tmp = makeTmp();
  try {
    tmp.file("mixed/total-garbage.json", "not json");
    const files = PASS_FILES.map((f) => f).concat([tmp.dir + "/mixed"]);
    const r = runCli(["check", ...files, "--policy", FIXTURES.passPolicy]);
    assert.notEqual(r.status, 0, "healthy files + one unreadable file must not exit 0");
    assert.equal(r.status, 2);
    assert.match(r.stdout, /report-unreadable/);
  } finally {
    tmp.rm();
  }
});

test("unrecognised report shape exits 2 with the supported-format list", () => {
  const tmp = makeTmp();
  try {
    const bogus = tmp.file("weird.json", { hello: "world" });
    const r = runCli(["check", bogus, "--policy", FIXTURES.strictPolicy]);
    assert.equal(r.status, 2);
    assert.match(r.stdout + r.stderr, /unrecognised report shape/);
    assert.match(r.stdout + r.stderr, /SARIF 2\.1\.0/);
  } finally {
    tmp.rm();
  }
});

test("unmeasurable delta: block-new-findings with an unreadable baseline fails closed (exit 2)", () => {
  const r = runCli(["check", FIXTURES.npmAuditVulns, "--policy", FIXTURES.deltaPolicy, "--baseline", "examples/baselines/nope.json"]);
  assert.equal(r.status, 2);
  assert.match(r.stderr, /cannot load baseline/);
});

test("--allow-missing is explicit: it downgrades NOT-RUN to a LOGGED warning, never silent silence", () => {
  // Minimal policy: exactly one required stage (the one the fixture says was
  // NOT-RUN). With the override the verdict passes but the warning records
  // precisely what was not checked.
  const tmp = makeTmp();
  try {
    tmp.file("policy.json", { version: 1, rules: [{ type: "require-stages", stages: ["secrets"] }] });
    const strict = runCli(["gate", FIXTURES.notrunDir, "--policy", tmp.dir + "/policy.json"]);
    assert.equal(strict.status, 2, "without the override: exit 2");
    const r = runCli(["gate", FIXTURES.notrunDir, "--policy", tmp.dir + "/policy.json", "--allow-missing"]);
    assert.equal(r.status, 0, "explicit operator override -> tolerated");
    assert.match(r.stdout, /--allow-missing override: required stage "secrets" was not-run/);
    assert.match(r.stdout, /NOT-RUN/);
  } finally {
    tmp.rm();
  }
});

test("--allow-missing downgrades unreadable files too, visibly", () => {
  const tmp = makeTmp();
  try {
    tmp.file("mixed/broken.json", "{oops");
    const r = runCli(["check", ...PASS_FILES, tmp.dir + "/mixed/broken.json", "--policy", FIXTURES.passPolicy, "--allow-missing"]);
    assert.equal(r.status, 0);
    assert.match(r.stdout, /--allow-missing override: unreadable report broken\.json/);
  } finally {
    tmp.rm();
  }
});

test("a stage that ran but produced no findings for a required stage still counts as evidence (ok, not not-run)", () => {
  // Guards against over-eager fail-closed: absence of FINDINGS is not absence of the STAGE.
  const r = runCli(["check", ...PASS_FILES, "--policy", FIXTURES.passPolicy]);
  assert.equal(r.status, 0);
  assert.match(r.stdout, /PASS/);
});
