/**
 * Workflow template linting.
 *
 * Prefers actionlint when it is installed; otherwise (and ALWAYS in addition)
 * runs structural checks implemented here so validation never silently vanishes:
 *   - parses as our YAML subset (malformed YAML fails the check)
 *   - top-level `on:` key must be quoted ("on":) — the YAML 1.1 boolean trap
 *   - every job has runs-on and steps (or uses)
 *   - every `uses:` action is pinned (a tag/SHA after @), branch refs rejected
 *   - permissions: present at workflow level and least-privilege
 *     (security-events: write only in jobs that upload SARIF)
 *   - concurrency: group present
 *   - no secret material inlined (env values that look like tokens)
 */
import { spawnSync } from "node:child_process";
import { readFile } from "node:fs/promises";
import { parseYamlSubset, mapGet, mapHas, isYamlMap, isYamlSeq, type YamlValue } from "./yaml.js";

export interface LintIssue {
  file: string;
  severity: "error" | "warning";
  message: string;
}

const PINNED_ACTIONS = /^(actions\/checkout|actions\/setup-node|actions\/upload-artifact|actions\/download-artifact|actions\/github-script|github\/codeql-action|aquasecurity\/trivy-action|gitleaks\/gitleaks-action)@/;

export function lintWorkflowText(text: string, file: string): LintIssue[] {
  const issues: LintIssue[] = [];
  const err = (message: string) => issues.push({ file, severity: "error", message });
  const warn = (message: string) => issues.push({ file, severity: "warning", message });

  let doc: YamlValue;
  try {
    doc = parseYamlSubset(text);
  } catch (e) {
    err(`YAML does not parse: ${(e as Error).message}`);
    return issues;
  }
  if (!isYamlMap(doc)) {
    err("workflow root is not a mapping");
    return issues;
  }
  const root = doc;

  // on quoting trap
  const onEntry = root.entries.find((e) => e.key === "on" || e.key === "true");
  if (!onEntry) {
    err('missing top-level "on" trigger block');
  } else if (!onEntry.quotedKey && onEntry.rawKey.toLowerCase() !== "on") {
    err(`top-level trigger key "${onEntry.rawKey}" parsed as boolean — use "on":`);
  } else if (!onEntry.quotedKey) {
    warn('bare `on:` accepted by GitHub but parses as `true` in YAML 1.1 parsers; prefer `"on":`');
  }

  if (!mapHas(root, "name")) warn("workflow has no top-level name");
  if (!mapHas(root, "concurrency")) err("no concurrency block — parallel pushes on the same ref waste runners");

  // permissions
  const perms = mapGet(root, "permissions");
  if (!isYamlMap(perms)) {
    err('missing top-level permissions block (least privilege requires explicit "permissions:")');
  }
  const rootPerms = permMap(perms);
  if (rootPerms.get("contents") !== "read") warn('top-level permissions.contents should be "read"');
  if (rootPerms.get("security-events") === "write") {
    err("security-events: write belongs on the SARIF-upload jobs only, not the workflow root");
  }
  if (rootPerms.get("pull-requests") === "write") {
    err("pull-requests: write belongs on the PR-comment job only, not the workflow root");
  }

  // jobs
  const jobs = mapGet(root, "jobs");
  if (!isYamlMap(jobs)) {
    err("missing jobs block");
    return issues;
  }
  for (const job of jobs.entries) {
    const name = job.key;
    const j = job.value;
    if (!isYamlMap(j)) {
      err(`job "${name}" is not a mapping`);
      continue;
    }
    const uses = mapGet(j, "uses");
    if (uses) {
      if (typeof uses !== "string" || !uses.startsWith("./") && !uses.includes("/")) {
        err(`job "${name}": reuses workflow "${uses}" which is not a local path reference`);
      }
      continue;
    }
    if (!mapHas(j, "runs-on")) err(`job "${name}": missing runs-on`);
    const steps = mapGet(j, "steps");
    if (!isYamlSeq(steps) || steps.items.length === 0) {
      err(`job "${name}": missing steps`);
    } else {
      for (const sV of steps.items) {
        const s = sV;
        if (!isYamlMap(s)) continue;
        const u = mapGet(s, "uses");
        if (typeof u === "string") {
          if (!u.includes("@")) err(`job "${name}": action "${u}" is not pinned to a version or SHA`);
          else {
            const ref = u.slice(u.indexOf("@") + 1);
            if (/^(main|master|latest|stable|develop)$/.test(ref)) {
              err(`job "${name}": action "${u}" pins to a branch, not an immutable version`);
            }
            if (PINNED_ACTIONS.test(u) && !/^[0-9a-f]{40}$/.test(ref)) {
              warn(`job "${name}": "${u}" uses a mutable tag; a full commit SHA is stronger`);
            }
          }
        }
        const stepPerms = mapGet(s, "env");
        if (isYamlMap(stepPerms)) {
          for (const e of stepPerms.entries) {
            if (typeof e.value === "string" && looksLikeSecret(e.value)) {
              err(`job "${name}": env "${e.key}" looks like embedded credential material — use GitHub secrets`);
            }
          }
        }
      }
    }
    const jp = permMap(mapGet(j, "permissions"));
    if (jp.get("security-events") === "write") {
      const uploadsSarif = JSON.stringify(job.value).includes("upload-sarif");
      if (!uploadsSarif) {
        err(`job "${name}": security-events: write without a codeql upload-sarif step — broader than needed`);
      }
    }
  }
  return issues;
}

function permMap(v: YamlValue | undefined): Map<string, string> {
  const out = new Map<string, string>();
  if (isYamlMap(v)) {
    for (const e of v.entries) if (typeof e.value === "string") out.set(e.key, e.value);
  }
  return out;
}

/** Obviously fake values pass (fixtures use them); real-shaped tokens do not. */
function looksLikeSecret(v: string): boolean {
  if (/REPLACE_ME|GITHUB_TOKEN|secrets\./.test(v)) return false;
  return /^(gh[pousr]_[0-9A-Za-z]{36,}|github_pat_[0-9A-Za-z_]{40,}|AKIA[0-9A-Z]{16}|xox[baprs]-[0-9A-Za-z-]{10,})$/.test(v);
}

export async function lintWorkflowFile(file: string): Promise<LintIssue[]> {
  const text = await readFile(file, "utf8");
  return lintWorkflowText(text, file);
}

/**
 * Build actionlint argv. Flags MUST precede paths: actionlint parses with Go's
 * flag package, which stops at the first non-flag argument, so a trailing
 * "-no-color" is opened as a file named "-no-color" and the run fails with an
 * error unrelated to the workflows being linted.
 */
export function actionlintArgs(files: string[]): string[] {
  return ["-no-color", ...files];
}

/** Try actionlint; report whether it was used so CI logs stay honest. */
export function runActionlint(files: string[]): { used: boolean; output: string; exitCode: number } {
  const probe = spawnSync("actionlint", ["--version"], { encoding: "utf8" });
  if (probe.error || probe.status !== 0) {
    return { used: false, output: "actionlint not installed — structural checks only", exitCode: 0 };
  }
  const run = spawnSync("actionlint", actionlintArgs(files), { encoding: "utf8" });
  return {
    used: true,
    output: [run.stdout, run.stderr].filter(Boolean).join("\n"),
    exitCode: run.status ?? 2,
  };
}
