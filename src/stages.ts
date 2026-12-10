/**
 * Local stage execution: DETECT tools, don't assume them.
 *
 * For each stage we probe candidate CLIs. If one exists we run it and parse
 * its written output into the normalised format. If none exist we still write
 * a normalised report with status "not-run" and zero findings — every stage
 * emits a result shape even when the tool is absent, and the policy engine
 * turns "not-run" into a hard, unauditable failure by default (exit 2).
 * `--allow-missing` is the explicit, logged override.
 */
import { spawnSync } from "node:child_process";
import { mkdirSync, existsSync } from "node:fs";
import { writeFile } from "node:fs/promises";
import * as path from "node:path";
import { STAGE_ORDER, isStage, type LoadedReport, type Stage } from "./types.js";

export interface ToolSpec {
  bin: string;
  versionArgs: string[];
  /** Build the argv that produces a report at `outFile` (raw tool output). */
  command: (ctx: RunCtx) => string[] | Promise<string[]>;
  /** stdin capture instead of tool-written file. */
  stdoutToFile?: boolean;
  blurb: string;
}

export interface RunCtx {
  dir: string; // repo dir to scan
  outFile: string; // raw report path
  image?: string; // container image ref
  useDocker: boolean;
}

export interface StageRunResult {
  stage: Stage;
  tool: string;
  status: "ok" | "not-run" | "failed";
  reason?: string;
  rawFile?: string;
  reportFile?: string;
  report: LoadedReport;
  exitCode?: number;
}

/** Which tools can serve each stage, in preference order. */
export const STAGE_TOOLS: Record<Stage, ToolSpec[]> = {
  secrets: [
    {
      bin: "gitleaks",
      versionArgs: ["version"],
      command: (c) => ["detect", "--source", c.dir, "--report-format", "sarif", "--report-path", c.outFile, "--redact", "--no-banner"],
      blurb: "gitleaks detect → SARIF",
    },
    {
      bin: "secretguard",
      versionArgs: ["--version"],
      command: (c) => ["scan", c.dir, "--format", "sarif", "--output", c.outFile],
      blurb: "secretguard scan → SARIF (sibling project)",
    },
    {
      bin: "trivy",
      versionArgs: ["--version"],
      command: (c) => ["fs", "--scanners", "secret", "--format", "json", "--output", c.outFile, c.dir],
      blurb: "trivy secret scan → JSON",
    },
  ],
  deps: [
    {
      bin: "npm",
      versionArgs: ["--version"],
      command: (c) => ["audit", "--json"],
      stdoutToFile: true,
      blurb: "npm audit --json (needs package-lock.json in target)",
    },
    {
      bin: "pip-audit",
      versionArgs: ["--version"],
      command: (c) => ["-r", path.join(c.dir, "requirements.txt"), "-f", "json", "-o", c.outFile],
      blurb: "pip-audit → JSON",
    },
    {
      bin: "govulncheck",
      versionArgs: ["-version"],
      command: (c) => ["-json", "./..."],
      stdoutToFile: true,
      blurb: "govulncheck → JSON",
    },
    {
      bin: "trivy",
      versionArgs: ["--version"],
      command: (c) => ["fs", "--scanners", "vuln", "--format", "json", "--output", c.outFile, c.dir],
      blurb: "trivy fs vuln scan → JSON",
    },
  ],
  sast: [
    {
      bin: "semgrep",
      versionArgs: ["--version"],
      command: (c) => ["scan", "--config", "p/default", "--sarif", "-o", c.outFile, c.dir],
      blurb: "semgrep → SARIF",
    },
    {
      bin: "trivy",
      versionArgs: ["--version"],
      command: (c) => ["misconfig", "--format", "json", "--output", c.outFile, c.dir],
      blurb: "trivy misconfig as SAST fallback → JSON",
    },
  ],
  container: [
    {
      bin: "trivy",
      versionArgs: ["--version"],
      command: (c) => ["image", "--format", "json", "--output", c.outFile, c.image ?? "latest"],
      blurb: "trivy image → JSON",
    },
    {
      bin: "grype",
      versionArgs: ["version"],
      command: (c) => [c.image ?? ".", "-o", "json"],
      stdoutToFile: true,
      blurb: "grype → JSON",
    },
  ],
  iac: [
    {
      bin: "trivy",
      versionArgs: ["--version"],
      command: (c) => ["config", "--format", "json", "--output", c.outFile, c.dir],
      blurb: "trivy config → JSON",
    },
    {
      bin: "checkov",
      versionArgs: ["--version"],
      command: (c) => ["-d", c.dir, "-o", "json", "--output-file-path", path.dirname(c.outFile)],
      blurb: "checkov → JSON",
    },
  ],
  policy: [],
};

function detect(bin: string): boolean {
  const tryShell = process.platform === "win32";
  const candidates: { shell: boolean }[] = tryShell ? [{ shell: true }] : [{ shell: false }, { shell: true }];
  for (const c of candidates) {
    const r = spawnMissingSafe(bin, c.shell);
    if (!r.missing) return true;
  }
  return false;
}

/** cmd.exe cannot run .cmd shims (npm et al.) without shell:true, and passing
 *  an argv ARRAY with shell:true triggers Node's DEP0190 warning. Building one
 *  quoted command string keeps detection/invocation identical and quiet. */
function winQuote(s: string): string {
  // Inside double quotes cmd.exe treats &|<>^() literally; only the quote
  // itself needs escaping for the target program's CommandLineToArgvW parse.
  return '"' + s.replace(/"/g, '\\"') + '"';
}
function shellCommand(bin: string, args: string[]): string {
  return [bin, ...args].map(winQuote).join(" ");
}

function spawnMissingSafe(bin: string, shell: boolean): { missing: boolean; out?: string } {
  try {
    const r = shell
      ? spawnSync(shellCommand(bin, ["--version"]), { shell: true, encoding: "utf8", timeout: 15000 })
      : spawnSync(bin, ["--version"], { shell: false, encoding: "utf8", timeout: 15000 });
    if (r.error) return { missing: true };
    // With shell:true a nonexistent binary surfaces as a nonzero cmd.exe exit
    // (9009/1), NOT as r.error — a failed `--version` probe means "not there".
    if (r.status !== 0) return { missing: true };
    const out = (r.stdout ?? "").split("\n")[0]?.trim().slice(0, 60);
    return { missing: false, out };
  } catch {
    return { missing: true };
  }
}

function invoke(bin: string, args: string[], opts: { cwd?: string; timeoutMs?: number } = {}): { status: number | null; stdout: string; stderr: string; missing: boolean; signal?: string } {
  const tryShell = process.platform === "win32";
  const shells = tryShell ? [true] : [false, true];
  for (const shell of shells) {
    const r = shell
      ? spawnSync(shellCommand(bin, args), { shell: true, encoding: "utf8", cwd: opts.cwd, timeout: opts.timeoutMs ?? 600000, maxBuffer: 64 * 1024 * 1024 })
      : spawnSync(bin, args, { shell: false, encoding: "utf8", cwd: opts.cwd, timeout: opts.timeoutMs ?? 600000, maxBuffer: 64 * 1024 * 1024 });
    if (r.error && (r.error as NodeJS.ErrnoException).code === "ENOENT") continue;
    return {
      status: r.status,
      stdout: r.stdout ?? "",
      stderr: r.stderr ?? "",
      missing: !!r.error,
      signal: r.signal ?? undefined,
    };
  }
  return { status: null, stdout: "", stderr: "tool not runnable", missing: true };
}

function normalisedFile(dir: string, stage: Stage, tool: string): string {
  return path.join(dir, `${stage}.${tool}.secops.json`);
}

export async function writeNormalised(file: string, report: LoadedReport, scanned?: number): Promise<void> {
  const doc = {
    tool: "secops-pipeline",
    reportVersion: 1,
    stage: report.stage,
    toolName: report.tool,
    status: report.status,
    reason: report.reason,
    notes: report.notes,
    scanned,
    findings: report.findings,
    generatedAt: new Date().toISOString(),
  };
  await writeFile(file, JSON.stringify(doc, null, 2) + "\n", "utf8");
}

/**
 * Run one stage locally. Returns the normalised report whether or not a tool
 * exists — absence produces status "not-run", never a silently empty pass.
 */
export async function runStage(
  stage: Stage,
  dir: string,
  reportDir: string,
  opts: { image?: string; useDocker: boolean },
): Promise<StageRunResult> {
  mkdirSync(reportDir, { recursive: true });
  if (stage === "policy") {
    const report: LoadedReport = {
      file: "policy", format: "secops-normalised", stage: "policy", tool: "secops-pipeline",
      findings: [], status: "ok", notes: ["policy evaluation runs via gate/check"],
    };
    const f = normalisedFile(reportDir, stage, "secops-pipeline");
    await writeNormalised(f, report);
    return { stage, tool: "secops-pipeline", status: "ok", report, reportFile: f };
  }
  if (stage === "container" && opts.useDocker) {
    if (!detect("docker")) {
      const report: LoadedReport = {
        file: stage, format: "secops-normalised", stage, tool: "docker", findings: [],
        status: "not-run", reason: "--docker requested but docker CLI is not available",
      };
      const f = normalisedFile(reportDir, stage, "none");
      await writeNormalised(f, report);
      return { stage, tool: "none", status: "not-run", reason: report.reason, report, reportFile: f };
    }
  }
  const specs = STAGE_TOOLS[stage] ?? [];
  for (const spec of specs) {
    if (!detect(spec.bin)) continue;
    const rawFile = path.join(reportDir, `${stage}.${spec.bin}.raw.json`);
    let args: string[];
    try {
      args = await spec.command({ dir, outFile: rawFile, image: opts.image, useDocker: opts.useDocker });
    } catch (e) {
      return notRun(stage, spec.bin, reportDir, `cannot build command: ${(e as Error).message}`);
    }
    // deps/npm needs the manifest in cwd
    const cwd = spec.bin === "npm" ? dir : process.cwd();
    if (spec.bin === "npm" && !existsSync(path.join(dir, "package-lock.json"))) {
      continue; // npm exists but cannot audit a project with no lockfile
    }
    const result = invoke(spec.bin, args, { cwd, timeoutMs: 600000 });
    if (result.missing) continue;
    let raw = result.stdout;
    if (spec.stdoutToFile) {
      if (result.status === 127) continue;
      await writeFile(rawFile, raw, "utf8");
    }
    const { loadReportFile } = await import("./readers.js");
    try {
      const report = await loadReportFile(rawFile, { defaultStage: stage });
      const out = normalisedFile(reportDir, stage, spec.bin);
      await writeNormalised(out, report);
      return {
        stage, tool: spec.bin,
        status: "ok", // exit codes are NOT trusted; the parsed report is the evidence
        exitCode: result.status ?? undefined,
        rawFile, reportFile: out, report,
      };
    } catch (err) {
      return {
        stage, tool: spec.bin, status: "failed",
        reason: `tool ran (exit ${result.status}) but its output at ${path.basename(rawFile)} could not be parsed: ${(err as Error).message}`,
        rawFile,
        report: { file: path.basename(rawFile), format: "secops-normalised", stage, tool: spec.bin, findings: [], status: "failed", reason: "unparseable tool output" },
      };
    }
  }
  const wanted = specs.map((s) => s.bin).join(" / ") || "no known tools";
  return notRun(stage, "none", reportDir, `none of ${wanted} found on PATH`);
}

function notRun(stage: Stage, tool: string, reportDir: string, reason: string): Promise<StageRunResult> {
  const report: LoadedReport = {
    file: stage, format: "secops-normalised", stage, tool, findings: [],
    status: "not-run", reason,
  };
  const f = normalisedFile(reportDir, stage, "none");
  return writeNormalised(f, report).then(() => ({
    stage, tool, status: "not-run" as const, reason, report, reportFile: f,
  }));
}

export function parseStageList(args: string[]): Stage[] | { error: string } {
  const out: Stage[] = [];
  for (const a of args) {
    if (!isStage(a)) return { error: `unknown stage "${a}" — choose from: secrets deps sast container iac policy` };
    out.push(a);
  }
  return [...new Set(out)].sort((a, b) => STAGE_ORDER[a] - STAGE_ORDER[b]);
}
