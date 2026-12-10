/**
 * Version-independent test runner.
 *
 * `npm test` used to be `node --test "tests/*.test.js"`. The test runner only
 * expands glob patterns from Node 21 onward, so on Node 20 the quoted glob was
 * read as a literal filename and the run failed — while Node 22 passed. That
 * shipped a package.json promising `engines.node >= 20` behind a script that
 * actually required 22.
 *
 * Passing the files explicitly works on every supported version and leaves
 * Node's own reporter and exit codes intact.
 */
import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";

const dir = path.resolve("tests");
const files = fs
  .readdirSync(dir)
  .filter((f) => f.endsWith(".test.js"))
  .sort()
  .map((f) => path.join(dir, f));

if (files.length === 0) {
  console.error(`no test files found in ${dir}`);
  process.exit(2);
}

const result = spawnSync(process.execPath, ["--test", ...files], { stdio: "inherit" });

if (result.error) {
  console.error(`test runner failed to start: ${result.error.message}`);
  process.exit(2);
}

// A signal-terminated run reports status 0 with no test output; treat anything
// other than a clean exit as not-green rather than trusting the number alone.
if (result.signal || result.status === null) {
  console.error(`test runner terminated by signal ${result.signal ?? "unknown"}`);
  process.exit(2);
}

console.log(`ran ${files.length} test files -> exit ${result.status}`);
process.exit(result.status);
