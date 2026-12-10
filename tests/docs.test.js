/**
 * Generated docs must be committed and current (docs --check is also a CI
 * step). The catalogue has nine rule kinds; POLICY.md is rendered from the
 * schema + RULE_DOCS so it cannot drift.
 */
import test from "node:test";
import assert from "node:assert/strict";
import * as fs from "node:fs";
import { runCli, repoPath } from "./helpers.mjs";

test("docs --check passes against the committed generated docs", () => {
  const r = runCli(["docs", "--check"]);
  assert.equal(r.status, 0, `stale generated docs: ${r.stderr}`);
  assert.match(r.stdout, /current/);
});

test("docs/POLICY.md documents all nine rule kinds, exit codes and every rule option", () => {
  const md = fs.readFileSync(repoPath("docs", "POLICY.md"), "utf8");
  for (const t of ["fail-on-severity", "allow", "require-stages", "require-sbom", "require-signed", "max-findings", "max-transitive-findings", "block-new-findings", "min-scanned"]) {
    assert.ok(md.includes("### `" + t + "`"), `POLICY.md covers ${t}`);
    assert.ok(md.includes("Rules (9 kinds)"), "rule count is nine");
  }
  assert.match(md, /\| 0 \| policy satisfied \|/);
  assert.match(md, /\| 1 \| policy violated \|/);
  assert.match(md, /\| 2 \|.*could not be audited/s);
});

test("docs/WORKFLOWS.md reports the templates as lint-passing and lists the stage matrix", () => {
  const md = fs.readFileSync(repoPath("docs", "WORKFLOWS.md"), "utf8");
  assert.match(md, /\*\*Lint: structural checks pass\*\*/);
  assert.match(md, /Stage → tool matrix/);
  for (const s of ["secrets", "deps", "sast", "container", "iac", "policy"]) {
    assert.ok(md.includes("| " + s + " |"), `matrix lists ${s}`);
  }
  assert.match(md, /NOT-RUN/);
});

test("docs --write is idempotent", () => {
  const a = runCli(["docs", "--write"]);
  assert.equal(a.status, 0);
  const b = runCli(["docs", "--check"]);
  assert.equal(b.status, 0, "regenerating twice yields identical output");
});
