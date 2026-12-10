/**
 * policy.json is schema-validated at load with actionable errors.
 * An unknown key must NOT be silently ignored — a typo'd rule property that
 * silently did nothing would make the gate weaker than the operator thinks.
 */
import test from "node:test";
import assert from "node:assert/strict";
import { runCli, makeTmp, FIXTURES } from "./helpers.mjs";

const VALID_FILE = FIXTURES.npmAuditVulns;
const BASE = ["check", VALID_FILE, "--format", "json"];

test("valid policy loads and evaluates", () => {
  const r = runCli([...BASE, "--policy", FIXTURES.strictPolicy]);
  assert.equal(r.status, 1); // violated, but auditable
  assert.ok(JSON.parse(r.stdout).violations.length > 0);
});

test("unknown TOP-LEVEL key is rejected with the key named", () => {
  const r = runCli([...BASE, "--policy", "examples/policies/invalid-unknown-key.policy.json"]);
  assert.equal(r.status, 2);
  assert.match(r.stderr, /does not satisfy policy\.schema\.json/);
  assert.match(r.stderr, /unknown property "defaults"/);
});

test("unknown RULE-LEVEL key is rejected and attributed to the oneOf branches", () => {
  const r = runCli([...BASE, "--policy", "examples/policies/invalid-rule-key.policy.json"]);
  assert.equal(r.status, 2);
  assert.match(r.stderr, /unknown property "owner"/);
  assert.match(r.stderr, /matches no branch of oneOf/);
});

test("unknown rule TYPE is rejected", () => {
  const tmp = makeTmp();
  try {
    tmp.file("policy.json", { version: 1, rules: [{ type: "block-anything-we-dont-have" }] });
    const r = runCli([...BASE, "--policy", tmp.file("p2.json", { version: 1, rules: [{ type: "nope" }] })]);
    assert.equal(r.status, 2);
    assert.match(r.stderr, /is not one of/);
  } finally {
    tmp.rm();
  }
});

test("allow entry without reason/expires is rejected (schema requires both)", () => {
  const tmp = makeTmp();
  try {
    tmp.file("policy.json", { version: 1, rules: [{ type: "allow", id: "CVE-1" }] });
    const r = runCli([...BASE, "--policy", tmp.dir + "/policy.json"]);
    assert.equal(r.status, 2);
    assert.match(r.stderr, /missing required property "reason"/);
    assert.match(r.stderr, /missing required property "expires"/);
  } finally {
    tmp.rm();
  }
});

test("unparseable expires date is caught by the semantic pass", () => {
  const tmp = makeTmp();
  try {
    tmp.file("policy.json", {
      version: 1,
      rules: [{ type: "allow", id: "CVE-1", reason: "documented deferral", expires: "sometime next year maybe" }],
    });
    const r = runCli([...BASE, "--policy", tmp.dir + "/policy.json"]);
    assert.equal(r.status, 2);
    assert.match(r.stderr, /is not a parseable date/);
  } finally {
    tmp.rm();
  }
});

test("unknown severity value is caught", () => {
  const tmp = makeTmp();
  try {
    tmp.file("policy.json", { version: 1, rules: [{ type: "fail-on-severity", severity: "catastrophic" }] });
    const r = runCli([...BASE, "--policy", tmp.dir + "/policy.json"]);
    assert.equal(r.status, 2);
    assert.match(r.stderr, /unknown severity "catastrophic"/);
  } finally {
    tmp.rm();
  }
});

test("malformed JSON policy exits 2 with a clear message", () => {
  const tmp = makeTmp();
  try {
    tmp.file("policy.json", "{ rules: [ oops }");
    const r = runCli([...BASE, "--policy", tmp.dir + "/policy.json"]);
    assert.equal(r.status, 2);
    assert.match(r.stderr, /invalid JSON/);
  } finally {
    tmp.rm();
  }
});

test("missing policy file exits 2 and points at init", () => {
  const r = runCli([...BASE, "--policy", "examples/policies/definitely-absent.json"]);
  assert.equal(r.status, 2);
  assert.match(r.stderr, /cannot read policy file/);
  assert.match(r.stderr, /hint: Run `secops-pipeline init`/);
});

test("empty rules array is rejected (minItems 1)", () => {
  const tmp = makeTmp();
  try {
    tmp.file("policy.json", { version: 1, rules: [] });
    const r = runCli([...BASE, "--policy", tmp.dir + "/policy.json"]);
    assert.equal(r.status, 2);
    assert.match(r.stderr, /fewer than minItems 1/);
  } finally {
    tmp.rm();
  }
});

test("wrong version is rejected", () => {
  const tmp = makeTmp();
  try {
    tmp.file("policy.json", { version: 2, rules: [{ type: "fail-on-severity", severity: "high" }] });
    const r = runCli([...BASE, "--policy", tmp.dir + "/policy.json"]);
    assert.equal(r.status, 2);
    assert.match(r.stderr, /expected constant 1/);
  } finally {
    tmp.rm();
  }
});

test("starter policy written by init is schema-valid (round trip)", () => {
  const tmp = makeTmp();
  try {
    const r1 = runCli(["init", "--dir", tmp.dir]);
    assert.equal(r1.status, 0);
    const r2 = runCli(["check", FIXTURES.trivyContainer, "--policy", tmp.dir + "/policy.json"]);
    // starter policy has block-new-findings: no baseline -> fail closed 2, NOT "invalid policy"
    assert.equal(r2.status, 2);
    assert.doesNotMatch(r2.stderr, /does not satisfy policy\.schema\.json/);
    assert.match(r2.stdout + r2.stderr, /unmeasurable|not-run|no baseline/i);
  } finally {
    tmp.rm();
  }
});
