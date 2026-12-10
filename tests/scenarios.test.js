/**
 * The four `check` scenarios against recorded fixtures, each asserting the
 * exact exit code AND the evidence in the rendered verdict.
 *   A: policy satisfied                    -> exit 0
 *   B: findings at/above threshold         -> exit 1
 *   C: expired allowlist entry             -> exit 1 (expired exception is a violation)
 *   D: new findings vs baseline            -> exit 1 (delta gate)
 * plus the happy delta direction (complete baseline -> exit 0).
 */
import test from "node:test";
import assert from "node:assert/strict";
import { runCli, makeTmp, FIXTURES, PASS_FILES, STRICT_FILES } from "./helpers.mjs";

test("scenario A — policy satisfied exits 0", () => {
  const r = runCli(["check", ...PASS_FILES, "--policy", FIXTURES.passPolicy]);
  assert.equal(r.status, 0, `expected pass, got ${r.status}:\n${r.stdout}${r.stderr}`);
  assert.match(r.stdout, /PASS — policy satisfied/);
  for (const stage of ["secrets", "deps", "sast"]) {
    assert.match(r.stdout, new RegExp(stage + "\\s+ok"), `stage matrix shows ${stage} ok`);
  }
  assert.match(r.stdout, /signed=present/);
  assert.match(r.stdout, /rules evaluated:.*fail-on-severity.*require-stages/s);
});

test("scenario B — findings at/above threshold exit 1", () => {
  const r = runCli(["check", ...STRICT_FILES, "--policy", FIXTURES.strictPolicy]);
  assert.equal(r.status, 1, `expected policy fail, got ${r.status}:\n${r.stdout}${r.stderr}`);
  assert.match(r.stdout, /FAIL — \d+ policy violation\(s\)/);
  // threshold is "high": a critical SARIF hit and the trivy critical must appear
  assert.match(r.stdout, /\[fail-on-severity\] CRITICAL sast\/python\.lang\.security\.audit\.subprocess-shell-true/);
  assert.match(r.stdout, /\[fail-on-severity\] CRITICAL container\/CVE-2024-1234/);
  assert.match(r.stdout, /\[fail-on-severity\] HIGH secrets\/generic-api-key/);
  assert.match(r.stdout, />= threshold "high"/);
});

test("scenario B — --fail-on low tightens the gate to more violations on the same reports", () => {
  const loose = runCli(["check", ...STRICT_FILES, "--policy", FIXTURES.strictPolicy, "--format", "json"]);
  const tight = runCli(["check", ...STRICT_FILES, "--policy", FIXTURES.strictPolicy, "--fail-on", "low", "--format", "json"]);
  assert.equal(tight.status, 1);
  const vl = JSON.parse(loose.stdout).violations.filter((v) => v.rule === "fail-on-severity").length;
  const vt = JSON.parse(tight.stdout).violations.filter((v) => v.rule === "fail-on-severity").length;
  assert.ok(vt > vl, `lower threshold finds more (${vt} > ${vl})`);
});

test("scenario C — expired allowlist entry exits 1 and reports the expiry", () => {
  const r = runCli(["check", FIXTURES.trivyContainer, "--policy", FIXTURES.expiredPolicy]);
  assert.equal(r.status, 1, `expired allow must fail, got ${r.status}`);
  assert.match(r.stdout, /\[allow-expired\] allow entry "CVE-2024-1234" expired 2025-06-01/);
  // The finding it used to cover is evaluated normally again:
  assert.match(r.stdout, /\[fail-on-severity\] CRITICAL container\/CVE-2024-1234/);
  const j = runCli(["check", FIXTURES.trivyContainer, "--policy", FIXTURES.expiredPolicy, "--format", "json"]);
  const v = JSON.parse(j.stdout);
  assert.deepEqual(v.summary.expiredAllow, ["CVE-2024-1234"]);
  assert.equal(v.summary.allowed, 0, "an expired entry suppresses nothing");
});

test("scenario C control — the SAME entry unexpired suppresses the finding (exit 0)", () => {
  // Proves scenario C fails because of the EXPIRY, not because allow never works.
  const tmp = makeTmp();
  try {
    tmp.file("policy.json", {
      version: 1,
      rules: [
        { type: "fail-on-severity", severity: "critical" },
        { type: "allow", id: "CVE-2024-1234", reason: "tracked in SEC-201, renewal planned", expires: "2027-12-31" },
      ],
    });
    const r = runCli(["check", FIXTURES.trivyContainer, "--policy", tmp.dir + "/policy.json"]);
    assert.equal(r.status, 0, `active allow should pass:\n${r.stdout}`);
    assert.match(r.stdout, /allowed: 1/);
  } finally {
    tmp.rm();
  }
});

test("scenario D — new findings relative to baseline exit 1", () => {
  const r = runCli(["check", FIXTURES.npmAuditVulns, "--policy", FIXTURES.deltaPolicy, "--baseline", FIXTURES.inheritedBaseline]);
  assert.equal(r.status, 1, `regression vs baseline must fail, got ${r.status}`);
  assert.match(r.stdout, /\[block-new-findings\] NEW CRITICAL deps\/GHSA-xvch-5gv4-984h not in baseline inherited\.baseline\.json/);
  assert.match(r.stdout, /new vs baseline: 1/);
  // Inherited debt (lodash, present in the baseline) is NOT reported as new:
  assert.doesNotMatch(r.stdout, /NEW HIGH deps\/GHSA-35jh-r3h4-6j62/);
});

test("scenario D control — a complete baseline makes the same reports pass (exit 0)", () => {
  const r = runCli(["check", FIXTURES.npmAuditVulns, "--policy", FIXTURES.deltaPolicy, "--baseline", FIXTURES.completeBaseline]);
  assert.equal(r.status, 0, `no new findings vs complete baseline should pass:\n${r.stdout}${r.stderr}`);
  assert.match(r.stdout, /PASS/);
});

test("max-findings cap counts only the named severity", () => {
  const tmp = makeTmp();
  try {
    tmp.file("policy.json", {
      version: 1,
      rules: [{ type: "max-findings", severity: "medium", max: 0 }],
    });
    const r = runCli(["check", FIXTURES.trivyIac, "--policy", tmp.dir + "/policy.json"]);
    assert.equal(r.status, 1);
    assert.match(r.stdout, /1 medium findings in iac exceed cap 0|1 medium findings exceed cap 0/);
  } finally {
    tmp.rm();
  }
});
