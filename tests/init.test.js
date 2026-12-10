/**
 * `init` writes the pipeline into a temp copy of examples/demo-repo:
 * expected files, refuse-to-overwrite semantics, and — the YAML trap that
 * bites GitHub Actions templates — the generated workflows must PARSE with
 * the `on:` key handled correctly, permissions least-privilege, actions pinned.
 */
import test from "node:test";
import assert from "node:assert/strict";
import * as fs from "node:fs";
import * as path from "node:path";
import { runCli, makeTmp, copyDemoRepo } from "./helpers.mjs";
import { parseYamlSubset, mapGet, isYamlMap, isYamlSeq } from "../dist/yaml.js";
import { lintWorkflowText } from "../dist/workflowlint.js";

const EXPECTED = [
  path.join(".github", "workflows", "security.yml"),
  path.join(".github", "workflows", "security-reusable.yml"),
  "policy.json",
  "policy.schema.json",
  path.join(".github", "secops", "policy.schema.json"),
  "SECURITY.md",
];

function withDemo(fn) {
  const tmp = makeTmp("secops-init-");
  const repo = path.join(tmp.dir, "demo-repo");
  copyDemoRepo(repo);
  try {
    return fn(repo, tmp);
  } finally {
    tmp.rm();
  }
}

test("init writes every expected file and exits 0", () => {
  withDemo((repo) => {
    const r = runCli(["init", "--dir", repo]);
    assert.equal(r.status, 0, r.stdout + r.stderr);
    for (const f of EXPECTED) {
      assert.ok(fs.existsSync(path.join(repo, f)), `wrote ${f}`);
      assert.match(r.stdout, new RegExp("created\\s+" + f.replace(/[\\.*+?^${}()|[\]]/g, "\\$&")));
    }
    // hooks are opt-in
    assert.ok(!fs.existsSync(path.join(repo, ".githooks")), "no hooks without --hooks");
  });
});

test("init --hooks also writes pre-commit shell + powershell hooks", () => {
  withDemo((repo) => {
    const r = runCli(["init", "--dir", repo, "--hooks"]);
    assert.equal(r.status, 0);
    assert.ok(fs.existsSync(path.join(repo, ".githooks", "pre-commit")));
    assert.ok(fs.existsSync(path.join(repo, ".githooks", "pre-commit.ps1")));
    const sh = fs.readFileSync(path.join(repo, ".githooks", "pre-commit"), "utf8");
    assert.match(sh, /set -e/);
    assert.match(sh, /gate/);
  });
});

test("init refuses to overwrite existing files without --force, and leaves them byte-identical", () => {
  withDemo((repo) => {
    assert.equal(runCli(["init", "--dir", repo]).status, 0);
    const policy = path.join(repo, "policy.json");
    const custom = '{ "mine": true }\n';
    fs.writeFileSync(policy, custom, "utf8");
    const r = runCli(["init", "--dir", repo]);
    assert.equal(r.status, 0);
    assert.match(r.stdout, /skipped/);
    assert.equal(fs.readFileSync(policy, "utf8"), custom, "user edits survive a non-forced init");
  });
});

test("init --force overwrites", () => {
  withDemo((repo) => {
    runCli(["init", "--dir", repo]);
    const policy = path.join(repo, "policy.json");
    fs.writeFileSync(policy, "garbage", "utf8");
    const r = runCli(["init", "--dir", repo, "--force"]);
    assert.equal(r.status, 0);
    assert.match(r.stdout, /overwrote/);
    assert.doesNotThrow(() => JSON.parse(fs.readFileSync(policy, "utf8")));
    assert.equal(JSON.parse(fs.readFileSync(policy, "utf8")).version, 1);
  });
});

test("generated policy.json validates against the schema copy it shipped with", () => {
  withDemo((repo) => {
    runCli(["init", "--dir", repo]);
    // loadPolicy runs schema validation; use check to exercise it end-to-end:
    const r = runCli(["check", "examples/reports/deps.npm-audit.secops.json", "--policy", path.join(repo, "policy.json")]);
    assert.doesNotMatch(r.stderr, /does not satisfy policy\.schema\.json/);
  });
});

// ------------------------------------------------------------- YAML trap ----

test('generated workflows PARSE and the "on:" key is quoted (YAML 1.1 boolean trap)', () => {
  withDemo((repo) => {
    runCli(["init", "--dir", repo]);
    for (const f of EXPECTED.slice(0, 2)) {
      const text = fs.readFileSync(path.join(repo, f), "utf8");
      const doc = parseYamlSubset(text);
      assert.ok(isYamlMap(doc), `${f} parses as a mapping`);
      // Raw text must show the quoted key, not a bare on:
      assert.match(text, /^"on":$/m, `${f} quotes the on: key`);
      // Parsed shape: key is literally "on" and was quoted (a 1.1 parser that
      // folds bare on -> true would surface here as key "true" or quotedKey false).
      const entry = doc.entries.find((e) => e.key === "on" || e.key === "true");
      assert.ok(entry, `${f} exposes the trigger block`);
      assert.equal(entry.key, "on", 'key stays "on" — not boolean true');
      assert.equal(entry.quotedKey, true, `${f}: on-key is quoted`);
      assert.ok(isYamlMap(entry.value) || isYamlSeq(entry.value) || typeof entry.value === "string", "trigger value structured");
    }
  });
});

test("a deliberately UNQUOTED on-key is caught by the linter as a warning", () => {
  const issues = lintWorkflowText(
    'name: t\non:\n  push:\nconcurrency:\n  group: g\npermissions:\n  contents: read\njobs:\n  a:\n    runs-on: x\n    steps:\n      - run: echo ok\n',
    "bad.yml",
  );
  assert.ok(issues.some((i) => i.severity === "warning" && /parses as `true`/.test(i.message)),
    "bare on: warns about the YAML 1.1 boolean");
});

test("permissions blocks are least-privilege", () => {
  withDemo((repo) => {
    runCli(["init", "--dir", repo]);
    const text = fs.readFileSync(path.join(repo, ".github", "workflows", "security-reusable.yml"), "utf8");
    const doc = parseYamlSubset(text);
    const perms = mapGet(doc, "permissions");
    assert.ok(isYamlMap(perms), "root permissions block present");
    const keys = perms.entries.map((e) => e.key);
    assert.deepEqual(keys, ["contents"], "workflow root grants only contents: read");
    assert.equal(mapGet(perms, "contents"), "read");
    // security-events: write appears ONLY on jobs that upload SARIF
    const jobs = mapGet(doc, "jobs");
    assert.ok(isYamlMap(jobs));
    for (const job of jobs.entries) {
      const jp = mapGet(job.value, "permissions");
      if (isYamlMap(jp) && mapGet(jp, "security-events") === "write") {
        assert.ok(JSON.stringify(job.value).includes("upload-sarif"),
          `job ${job.key} may not hold security-events: write without uploading SARIF`);
      }
      const prw = isYamlMap(jp) ? mapGet(jp, "pull-requests") : undefined;
      if (prw === "write") assert.equal(job.key, "pr-comment", "only the PR-comment job may write PRs");
    }
  });
});

test("every action reference is pinned (no branch refs)", () => {
  withDemo((repo) => {
    runCli(["init", "--dir", repo]);
    for (const f of EXPECTED.slice(0, 2)) {
      const text = fs.readFileSync(path.join(repo, f), "utf8");
      const uses = [...text.matchAll(/^\s*(?:-\s+)?uses:\s*(\S+)/gm)].map((m) => m[1]);
      assert.ok(uses.length > 0, `${f} has action steps to check`);
      for (const u of uses) {
        if (u.startsWith("./")) continue; // local reusable-workflow reference: no version suffix applies
        assert.ok(u.includes("@"), `${u} is pinned`);
        assert.doesNotMatch(u, /@(main|master|latest|develop|stable)$/, `${u} pins a branch — not immutable`);
      }
    }
  });
});

test("generated workflows self-lint with zero errors", () => {
  withDemo((repo) => {
    runCli(["init", "--dir", repo]);
    for (const f of EXPECTED.slice(0, 2)) {
      const issues = lintWorkflowText(fs.readFileSync(path.join(repo, f), "utf8"), f);
      const errors = issues.filter((i) => i.severity === "error");
      assert.deepEqual(errors, [], `${f} must lint error-free: ${JSON.stringify(errors)}`);
    }
  });
});

test("no generated workflow embeds credential-shaped values", () => {
  withDemo((repo) => {
    runCli(["init", "--dir", repo, "--hooks"]);
    const ghDir = path.join(repo, ".github");
    const walk = (d) => fs.readdirSync(d, { withFileTypes: true }).flatMap((e) => e.isDirectory() ? walk(path.join(d, e.name)) : [path.join(d, e.name)]);
    for (const f of walk(ghDir).concat(walk(path.join(repo, ".githooks")))) {
      const text = fs.readFileSync(f, "utf8");
      // built-in token usage is by NAME reference only, never a literal value
      assert.doesNotMatch(text, /\bsecrets\.[A-Z_]+\s*[:=]\s*['"]?[A-Za-z0-9_-]{20,}/, `${f} inlines a secret value`);
    }
  });
});
