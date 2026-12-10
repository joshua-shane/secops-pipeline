/**
 * Output rendering: table (ANSI), json, markdown. One renderer per format,
 * shared by check, gate and run so a verdict looks identical everywhere.
 */
import { STAGE_ORDER, SEVERITIES, type Severity, type Stage, type Verdict } from "./types.js";

export interface RenderOptions {
  color: boolean;
  quiet: boolean;
}

const CODES: Record<string, string> = {
  reset: "0", bold: "1", dim: "2", red: "31", green: "32", yellow: "33", cyan: "36", grey: "90",
};

export class Palette {
  constructor(private on: boolean) {}
  wrap(code: string, s: string): string {
    return this.on ? `\u001b[${CODES[code]}m${s}\u001b[${CODES.reset}m` : s;
  }
  sev(s: Severity, text?: string): string {
    const t = text ?? s;
    if (s === "critical" || s === "high") return this.wrap("red", t);
    if (s === "medium") return this.wrap("yellow", t);
    if (s === "low") return this.wrap("cyan", t);
    return this.wrap("grey", t);
  }
  bold(s: string): string { return this.wrap("bold", s); }
  dim(s: string): string { return this.wrap("dim", s); }
  ok(s: string): string { return this.wrap("green", s); }
  bad(s: string): string { return this.wrap("red", s); }
  warn(s: string): string { return this.wrap("yellow", s); }
}

export function verdictToJson(v: Verdict): string {
  return JSON.stringify(
    {
      verdict: v.status,
      exitCode: v.exitCode,
      startedAt: v.startedAt,
      summary: v.summary,
      violations: v.violations,
      warnings: v.warnings,
      findings: v.findings,
    },
    null,
    2,
  );
}

function pad(s: string, n: number): string {
  return s.length >= n ? s : s + " ".repeat(n - s.length);
}
function rpad(s: string, n: number): string {
  return s.length >= n ? s : " ".repeat(n - s.length) + s;
}

export function renderTable(v: Verdict, p: Palette, opts: RenderOptions): string {
  const out: string[] = [];
  const badge =
    v.exitCode === 0 ? p.ok("PASS — policy satisfied") :
    v.exitCode === 1 ? p.bad(`FAIL — ${v.violations.length} policy violation(s)`) :
    p.bad(`ERROR — result not auditable (${v.violations.length} blocking issue(s))`);
  out.push(p.bold("secops-pipeline gate verdict"), "  " + badge);
  out.push("");

  // stage matrix
  const rows = v.summary.stages.slice().sort((a, b) => (a.stage > b.stage ? 1 : -1));
  const width = (s: string) => [...s].reduce((n, c) => n + (c.charCodeAt(0) > 255 ? 2 : 1), 0);
  const head = ["STAGE", "STATUS", "TOOL", ""];
  const body = rows.map((r) => [
    r.stage,
    r.status === "ok" ? p.ok("ok") : r.status === "not-run" ? p.warn("NOT-RUN") : p.bad(r.status),
    r.tool,
    r.status !== "ok" ? r.reason ?? "" : "",
  ]);
  const cols = [Math.max(width(head[0]), ...body.map((r) => width(r[0]))), 8, Math.max(width(head[2]), ...body.map((r) => width(r[2])))];
  out.push("  " + [pad(head[0], cols[0]), pad(head[1], cols[1]), pad(head[2], cols[2])].join("  "));
  out.push("  " + pad("─".repeat(cols[0]), cols[0]) + "  " + pad("─".repeat(cols[1]), cols[1]) + "  " + pad("─".repeat(cols[2]), cols[2]));
  for (const r of body) {
    out.push("  " + [pad(r[0], cols[0]), pad(stripAnsi(r[1]), cols[1]), pad(r[2], cols[2])].join("  ") + (r[3] ? "  " + p.dim(r[3]) : ""));
  }
  out.push("");

  // severity counts (post-suppression)
  const sevLine = SEVERITIES.map((s) => `${v.summary.bySeverity[s]} ${p.sev(s, s)}`).join("  ");
  out.push(`  findings (after suppression): ${sevLine}   allowed: ${v.summary.allowed}   new vs baseline: ${v.summary.newFindings}`);
  out.push(`  artifacts: sbom=${v.summary.sbom ? "present" : "absent"}  signed=${v.summary.signed ? "present" : "absent"}`);
  out.push("");

  if (v.violations.length) {
    out.push(p.bold(`  violations (${v.violations.length})`));
    for (const vio of v.violations.slice(0, opts.quiet ? 10 : 40)) {
      out.push(`   ${p.sev(vio.severity, "•")} [${vio.rule}] ${vio.message}`);
      if (vio.detail && !opts.quiet) out.push(`      ${p.dim(vio.detail)}`);
    }
    if (v.violations.length > (opts.quiet ? 10 : 40)) {
      out.push(`   … ${v.violations.length - (opts.quiet ? 10 : 40)} more (use --json for all)`);
    }
    out.push("");
  }
  if (v.warnings.length && !opts.quiet) {
    for (const w of v.warnings) out.push(`  ${p.warn("!")} ${w}`);
    out.push("");
  }
  out.push(p.dim(`  rules evaluated: ${v.rulesEvaluated.join(", ")}`));
  return out.join("\n");
}

export function renderMarkdown(v: Verdict): string {
  const lines: string[] = [];
  const icon = v.exitCode === 0 ? "✅" : v.exitCode === 1 ? "❌" : "⚠️";
  const label = v.exitCode === 0 ? "Policy satisfied" : v.exitCode === 1 ? "Policy violated" : "Not auditable — failing closed";
  lines.push(`## ${icon} secops-pipeline — ${label}`);
  lines.push("");
  lines.push(`| Stage | Status | Tool | Notes |`);
  lines.push(`|---|---|---|---|`);
  for (const s of v.summary.stages.slice().sort((a, b) => STAGE_ORDER[a.stage as Stage] - STAGE_ORDER[b.stage as Stage])) {
    lines.push(`| ${s.stage} | ${s.status === "ok" ? "✅ ok" : s.status === "not-run" ? "⬜ NOT-RUN" : "🟥 " + s.status} | ${s.tool} | ${s.reason ?? ""} |`);
  }
  lines.push("");
  lines.push(`Findings after suppression: **${SEVERITIES.map((s) => `${v.summary.bySeverity[s]} ${s}`).join(" · ")}** · allowed: ${v.summary.allowed} · new vs baseline: ${v.summary.newFindings} · SBOM: ${v.summary.sbom ? "yes" : "no"} · signed: ${v.summary.signed ? "yes" : "no"}`);
  lines.push("");
  if (v.violations.length) {
    lines.push(`### Violations (${v.violations.length})`);
    lines.push("");
    lines.push("| Severity | Rule | Detail |");
    lines.push("|---|---|---|");
    // Group by rule so repeated hits of one rule read as a block in the PR comment.
    const grouped = v.violations.slice().sort((a, b) => a.rule.localeCompare(b.rule));
    for (const vio of grouped) {
      const msg = (vio.message + (vio.detail ? ` — ${vio.detail}` : "")).replace(/\|/g, "\\|").replace(/\n/g, " ");
      lines.push(`| ${vio.severity} | \`${vio.rule}\` | ${msg} |`);
    }
    lines.push("");
  }
  if (v.warnings.length) {
    lines.push(`<details><summary>Warnings (${v.warnings.length})</summary>`);
    lines.push("");
    for (const w of v.warnings) lines.push(`- ${w}`);
    lines.push("");
    lines.push("</details>");
    lines.push("");
  }
  lines.push(`_Generated by secops-pipeline. The gate evaluates tool **output**; a stage that could not run fails closed rather than passing silently._`);
  return lines.join("\n");
}

function stripAnsi(s: string): string {
  return s.replace(/\u001b\[[0-9;]*m/g, "");
}
