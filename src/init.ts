/**
 * `init` — materialise the pipeline into the current (or target) repo:
 *   .github/workflows/security.yml            (caller)
 *   .github/workflows/security-reusable.yml   (the pipeline itself)
 *   policy.json                               (starter, schema-valid)
 *   SECURITY.md                               (posture + gate explanation)
 *   .githooks/pre-commit(+.ps1)               (optional secret stage)
 *
 * Refuses to overwrite without --force and prints a diff-style summary.
 */
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { existsSync } from "node:fs";
import * as path from "node:path";
import { fileURLToPath } from "node:url";
import { defaultStarterPolicy } from "./policy.js";
import { lintWorkflowText } from "./workflowlint.js";

const here = path.dirname(fileURLToPath(import.meta.url));
export const PKG_ROOT = findPkgRoot(here);

function findPkgRoot(from: string): string {
  let dir = from;
  for (let i = 0; i < 6; i++) {
    if (existsSync(path.join(dir, "package.json"))) return dir;
    dir = path.dirname(dir);
  }
  return from;
}

export interface WrittenFile {
  target: string;
  action: "created" | "skipped-exists" | "overwritten";
  lines: number;
}

export interface InitResult {
  files: WrittenFile[];
  lintIssues: { file: string; severity: string; message: string }[];
}

const SECURITY_MD = `# Security policy

This repository runs the **secops-pipeline** security workflow on every pull
request and push to the default branch (see \`.github/workflows/security.yml\`).

## What the pipeline does

Stages: secret scan, dependency audit, SAST, container scan, IaC scan, SBOM.
Each stage emits its **raw tool output** as a build artifact. A final gate job
evaluates those outputs against \`policy.json\` using
[\`secops-pipeline\`](https://github.com/joshua-shane/secops-pipeline).

The gate is fail-closed: a stage whose scanner is missing or whose output
cannot be parsed is treated as NOT-RUN and blocks, rather than passing
silently. Exception allowances require a reason and an expiry; expired
allowances fail the build.

## Reporting a vulnerability

Please report suspected vulnerabilities privately via
[GitHub security advisories](../../security/advisories/new). Do not open a
public issue. We aim to acknowledge within 5 business days.

## Out of scope

Findings in dependencies that only manifest with features this repository does
not use are still reviewed — but we gate on the delta against a baseline, so
record them with an expiring \`allow\` entry in \`policy.json\` instead of
silently ignoring them.
`;

function hookSh(policy: string): string {
  return `#!/bin/sh
# secops-pipeline pre-commit hook: local secret stage gate (fail closed).
# Install with: git config core.hooksPath .githooks
set -e
DIR="$(mktemp -d)"
trap 'rm -rf "$DIR"' EXIT
npx --yes secops-pipeline run secrets --dir . --out-dir "$DIR" --no-color
npx --yes secops-pipeline gate "$DIR" --policy ${JSON.stringify(policy)} --fail-on high --quiet --no-color
`;
}

function hookPs1(policy: string): string {
  return `# secops-pipeline pre-commit hook (Windows PowerShell): local secret stage gate.
$ErrorActionPreference = "Stop"
$dir = Join-Path $env:TEMP ("secops-" + [guid]::NewGuid())
New-Item -ItemType Directory -Path $dir | Out-Null
try {
  npx --yes secops-pipeline run secrets --dir . --out-dir $dir --no-color
  npx --yes secops-pipeline gate $dir --policy "${policy}" --fail-on high --quiet --no-color
} finally {
  Remove-Item -Recurse -Force $dir -ErrorAction SilentlyContinue
}
`;
}

async function readTemplate(name: string): Promise<string> {
  return readFile(path.join(PKG_ROOT, "templates", "workflows", name), "utf8");
}

export async function initRepo(target: string, opts: { force: boolean; hooks: boolean; policyName?: string }): Promise<InitResult> {
  const root = path.resolve(target);
  const files: WrittenFile[] = [];
  const lintIssues: InitResult["lintIssues"] = [];
  const policyFile = opts.policyName ?? "policy.json";

  const write = async (rel: string, content: string): Promise<void> => {
    const abs = path.join(root, rel);
    const existed = existsSync(abs);
    if (existed && !opts.force) {
      files.push({ target: rel, action: "skipped-exists", lines: content.split("\n").length });
      return;
    }
    await mkdir(path.dirname(abs), { recursive: true });
    await writeFile(abs, content, "utf8");
    files.push({ target: rel, action: existed ? "overwritten" : "created", lines: content.split("\n").length });
  };

  const caller = await readTemplate("security.yml");
  const reusable = await readTemplate("security-reusable.yml");
  await write(path.join(".github", "workflows", "security.yml"), caller);
  await write(path.join(".github", "workflows", "security-reusable.yml"), reusable);

  // starter policy (validated before writing — init cannot emit an invalid policy)
  const starter = defaultStarterPolicy();
  await write(policyFile, JSON.stringify(starter, null, 2) + "\n");

  // schema copy so the repo can validate policy.json in editors
  const schemaPath = path.join(PKG_ROOT, "schema", "policy.schema.json");
  const schemaText = await readFile(schemaPath, "utf8");
  await write("policy.schema.json", schemaText);
  await write(path.join(".github", "secops", "policy.schema.json"), schemaText);

  await write("SECURITY.md", SECURITY_MD);

  if (opts.hooks) {
    await write(path.join(".githooks", "pre-commit"), hookSh(policyFile));
    await write(path.join(".githooks", "pre-commit.ps1"), hookPs1(policyFile));
  }

  // Self-lint what we just wrote (or what already exists when skipped).
  for (const [rel, content] of [
    [path.join(".github", "workflows", "security.yml"), caller],
    [path.join(".github", "workflows", "security-reusable.yml"), reusable],
  ] as const) {
    for (const issue of lintWorkflowText(content, rel)) {
      lintIssues.push({ file: issue.file, severity: issue.severity, message: issue.message });
    }
  }
  return { files, lintIssues };
}
