/**
 * Repo-wide guard: no tracked-style file may contain a credential-shaped
 * literal. GitHub Push Protection rejects such pushes outright, so this test
 * runs locally and in CI BEFORE the push fails.
 *
 * The patterns below are assembled from fragments at runtime so this file
 * cannot match its own scan.
 */
import test from "node:test";
import assert from "node:assert/strict";
import * as fs from "node:fs";
import * as path from "node:path";
import { ROOT } from "./helpers.mjs";

const SKIP_DIRS = new Set(["node_modules", ".git", "dist", "coverage"]);
const TEXT_EXT = new Set(["", ".js", ".mjs", ".cjs", ".ts", ".json", ".md", ".yml", ".yaml", ".txt", ".ps1", ".sh", ".example", ".lock"]);

const PATTERNS = [
  // (fragment + fragment) — never written contiguously in this file
  ["(gh" + "p|gh" + "o|gh" + "u|gh" + "s)_[A-Za-z0-9]{36}", "GitHub token"],
  ["github" + "_pat_[A-Za-z0-9_]{40,}", "GitHub fine-grained token"],
  ["AK" + "IA[0-9A-Z]{16}", "AWS access key id"],
  ["sk_l" + "ive_[A-Za-z0-9]{16,}", "Stripe live secret"],
  ["sk_t" + "est_[A-Za-z0-9]{16,}", "Stripe test secret"],
  ["npm_" + "[A-Za-z0-9]{36}", "npm automation token"],
  ["xox" + "[baprs]-[A-Za-z0-9-]{10,}", "Slack token"],
  ["-----BEGIN" + " [A-Z ]*PRIVATE KEY-----", "PEM private key"],
  ["glpat-" + "[A-Za-z0-9_-]{20}", "GitLab PAT"],
];

function* walk(dir) {
  for (const e of fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
    if (e.isDirectory()) {
      if (!SKIP_DIRS.has(e.name)) yield* walk(path.join(dir, e.name));
    } else if (e.isFile()) {
      const ext = path.extname(e.name).toLowerCase();
      if (TEXT_EXT.has(ext)) yield path.join(dir, e.name);
    }
  }
}

test("no tracked file contains a credential-shaped literal", () => {
  const hits = [];
  for (const file of walk(ROOT)) {
    let text;
    try {
      text = fs.readFileSync(file, "utf8");
    } catch {
      continue;
    }
    for (const [src, label] of PATTERNS) {
      const re = new RegExp(src, "g");
      let m;
      while ((m = re.exec(text))) {
        // Allow explicit placeholders
        if (/REPLACE_ME/.test(m[0])) continue;
        hits.push(`${path.relative(ROOT, file)}: ${label} -> ${m[0].slice(0, 10)}…`);
      }
    }
  }
  assert.deepEqual(hits, [], "credential-shaped literals would break Push Protection:\n" + hits.join("\n"));
});

test("the scanner itself is live: planted synthetic matches are caught", () => {
  // Constructed at runtime so this source file stays clean too.
  const planted = "token=" + "ghp_" + "B".repeat(36);
  assert.match(planted, new RegExp(PATTERNS[0][0]));
  const placeholder = "ghp_" + "REPLACE_ME_NOT_A_REAL_TOKEN";
  const re = new RegExp(PATTERNS[0][0]);
  assert.ok(!re.test(placeholder) || /REPLACE_ME/.test(placeholder.match(re)?.[0] ?? "REPLACE_ME"), "placeholders exempt");
});

test("example fixtures use placeholder secret material only", () => {
  const att = fs.readFileSync(path.join(ROOT, "examples", "reports", "attestation.provenance.json"), "utf8");
  assert.match(att, /REPLACE_ME_NOT_A_REAL_KEYID/);
  assert.match(att, /REPLACE_ME_NOT_A_REAL_SIGNATURE/);
});
