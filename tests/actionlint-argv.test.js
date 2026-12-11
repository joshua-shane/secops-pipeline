/**
 * Regression test for the actionlint argument order.
 *
 * CI failed with:
 *   actionlint: could not read "-no-color": open -no-color: no such file or directory
 * because argv was built as [...files, "-no-color"]. Go's flag package stops
 * parsing at the first non-flag argument, so every token after the first path is
 * treated as an input file — the flag became a filename, actionlint exited 1, and
 * the lint job failed for a reason that had nothing to do with the workflows.
 *
 * The bug was invisible locally because actionlint is not installed here, and the
 * probe correctly reports "not installed". It only surfaced on a runner that
 * fetched actionlint.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { actionlintArgs, runActionlint } from "../dist/workflowlint.js";

const FILES = ["templates/workflows/security.yml", ".github/workflows/ci.yml"];

test("actionlint argv places every flag before the first path", () => {
  const argv = actionlintArgs(FILES);
  const firstPath = argv.findIndex((a) => !a.startsWith("-"));
  assert.ok(firstPath > 0, "expected at least one flag before paths");
  const trailing = argv.slice(firstPath).filter((a) => a.startsWith("-"));
  assert.deepEqual(
    trailing,
    [],
    `flags after the first path are parsed as filenames: ${trailing.join(", ")}`
  );
});

test("actionlint argv preserves the requested files in order", () => {
  const argv = actionlintArgs(FILES);
  assert.deepEqual(argv.slice(argv.length - FILES.length), FILES);
  assert.ok(argv.includes("-no-color"), "color must stay disabled for CI logs");
});

test("a single file still yields flag-first argv", () => {
  assert.deepEqual(actionlintArgs(["a.yml"]), ["-no-color", "a.yml"]);
});

test("no files means no stray path argument", () => {
  assert.deepEqual(actionlintArgs([]), ["-no-color"]);
});

test("runActionlint degrades honestly when actionlint is absent", () => {
  // The probe must not report success it did not earn: on a machine without
  // actionlint this returns used:false and exit 0, so CI says so out loud rather
  // than pretending the external linter ran.
  const r = runActionlint(FILES);
  assert.equal(typeof r.used, "boolean");
  if (!r.used) {
    assert.equal(r.exitCode, 0, "absent tool must not fabricate a failure");
    assert.match(r.output, /not installed/);
  }
});
