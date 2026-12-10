/**
 * CLI contract: help, version, and the exit-code discipline.
 * Malformed usage ALWAYS exits 2 — a mistyped gate invocation must never be
 * mistaken for a green result (exit 0) by a CI script.
 */
import test from "node:test";
import assert from "node:assert/strict";
import { runCli } from "./helpers.mjs";

test("--help exits 0 and prints usage", () => {
  const r = runCli(["--help"]);
  assert.equal(r.status, 0);
  assert.match(r.stdout, /USAGE/);
  assert.match(r.stdout, /COMMANDS/);
  assert.match(r.stdout, /EXIT CODES/);
  for (const cmd of ["init", "check", "gate", "run", "explain", "docs", "lint-workflows"]) {
    assert.ok(r.stdout.includes(cmd + " "), `usage mentions ${cmd}`);
  }
});

test("-h behaves like --help", () => {
  const r = runCli(["-h"]);
  assert.equal(r.status, 0);
  assert.match(r.stdout, /secops-pipeline/);
});

test("--version prints name and semver, exits 0", () => {
  const r = runCli(["--version"]);
  assert.equal(r.status, 0);
  assert.match(r.stdout.trim(), /^secops-pipeline \d+\.\d+\.\d+$/);
});

test("no arguments prints usage to stderr and exits 2 (not 0)", () => {
  const r = runCli([]);
  assert.equal(r.status, 2);
  assert.match(r.stderr, /USAGE/);
});

test("unknown command exits 2", () => {
  const r = runCli(["frobnicate"]);
  assert.equal(r.status, 2);
  assert.match(r.stderr, /unknown command "frobnicate"/);
});

test("unknown option exits 2 for each subcommand that takes options", () => {
  for (const args of [["check", "--bogus-flag", "x"], ["init", "--nope"], ["gate", "--wat", "."], ["run", "--zzz", "secrets"]]) {
    const r = runCli(args);
    assert.equal(r.status, 2, `${args.join(" ")} -> exit 2, got ${r.status}: ${r.stderr}`);
    assert.match(r.stderr, /unknown option/);
  }
});

test("check without --policy exits 2", () => {
  const r = runCli(["check", "examples/reports/sbom.cdx.json"]);
  assert.equal(r.status, 2);
  assert.match(r.stderr, /requires --policy/);
});

test("check rejects a bad --format value", () => {
  const r = runCli(["check", "examples/reports/sbom.cdx.json", "--policy", "examples/policies/pass.policy.json", "--format", "docx"]);
  assert.equal(r.status, 2);
  assert.match(r.stderr, /--format must be table\|json\|md/);
});

test("check rejects a bad --fail-on value", () => {
  const r = runCli(["check", "examples/reports/sbom.cdx.json", "--policy", "examples/policies/pass.policy.json", "--fail-on", "apocalyptic"]);
  assert.equal(r.status, 2);
  assert.match(r.stderr, /--fail-on must be one of/);
});

test("value flag given without a value exits 2", () => {
  const r = runCli(["check", "examples/reports/sbom.cdx.json", "--policy"]);
  assert.equal(r.status, 2);
  assert.match(r.stderr, /requires a value/);
});

test("run with an unknown stage exits 2 and lists valid stages", () => {
  const r = runCli(["run", "notastage"]);
  assert.equal(r.status, 2);
  assert.match(r.stderr, /unknown stage "notastage"/);
  assert.match(r.stderr, /secrets deps sast container iac policy/);
});

test("run with no stage exits 2", () => {
  const r = runCli(["run"]);
  assert.equal(r.status, 2);
  assert.match(r.stderr, /at least one stage/);
});

test("lint-workflows with no files exits 2", () => {
  const r = runCli(["lint-workflows"]);
  assert.equal(r.status, 2);
});

test("docs without --write or --check exits 2", () => {
  const r = runCli(["docs"]);
  assert.equal(r.status, 2);
  assert.match(r.stderr, /needs --write or --check/);
});

test("explain prints the full rule catalogue; unknown rule exits 2", () => {
  const ok = runCli(["explain"]);
  assert.equal(ok.status, 0);
  for (const t of ["fail-on-severity", "allow", "require-stages", "require-sbom", "require-signed", "max-findings", "max-transitive-findings", "block-new-findings", "min-scanned"]) {
    assert.ok(ok.stdout.includes("## " + t), `explain covers ${t}`);
  }
  const bad = runCli(["explain", "make-coffee"]);
  assert.equal(bad.status, 2);
  assert.match(bad.stderr, /unknown rule type/);
});
