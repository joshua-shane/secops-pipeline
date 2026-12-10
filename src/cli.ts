#!/usr/bin/env node
/**
 * secops-pipeline CLI — argument parsing and command wiring.
 *
 * Exit codes (documented in README and docs/POLICY.md):
 *   0  success / policy satisfied
 *   1  policy violated (or a lint finding, or a stage did not run cleanly)
 *   2  usage error, unreadable inputs, or a verdict that COULD NOT BE AUDITED.
 *      A gate that cannot inspect its evidence fails closed here — never 0.
 */
import { readFile, readdir, writeFile, stat } from "node:fs/promises";
import * as path from "node:path";
import { evaluatePolicy, loadBaseline, buildBaseline, type ArtifactEvidence, type BaselineData } from "./engine.js";
import { loadPolicy, PolicyError, RULE_DOCS } from "./policy.js";
import { loadReportFile, ReportError } from "./readers.js";
import { renderTable, renderMarkdown, verdictToJson, Palette } from "./render.js";
import { parseStageList, runStage } from "./stages.js";
import { isStage, type LoadedReport, type Severity, type Stage, type Verdict, type Violation } from "./types.js";
import { initRepo } from "./init.js";
import { lintWorkflowFile, runActionlint } from "./workflowlint.js";
import { generateDocs, writeDocs, checkDocsStale } from "./docs.js";
import { PKG_ROOT } from "./init.js";

const PROG = "secops-pipeline";

const USAGE = `${PROG} — reusable security pipeline + fail-closed policy gate

USAGE
  ${PROG} <command> [options] [args]

COMMANDS
  init [--dir <target>] [--force] [--hooks] [--policy <name>]
        Write workflow templates, starter policy.json, schema copy and
        SECURITY.md into a repository. Refuses to overwrite without --force.
  check <report...> --policy <file> [gate options]
        Evaluate the policy against explicit report files
        (SARIF / CycloneDX / trivy / grype / npm-audit / normalised JSON).
  gate <dir-or-file...> --policy <file> [gate options] [--write-baseline <out>]
        Evaluate the policy against every file in the given reports
        directories. Unparseable files fail closed (exit 2).
  run <stage...> [--dir <repo>] [--out-dir <reports>] [--image <ref>] [--docker]
        Execute stages locally (secrets deps sast container iac policy).
        A missing tool produces a NOT-RUN report, never a silent pass.
  render is intentionally absent — see README Roadmap.
  explain [rule-type]
        Print the rule catalogue (what each policy rule does and when it fails).
  docs [--write | --check]
        Regenerate docs/POLICY.md + docs/WORKFLOWS.md / assert they are current.
  lint-workflows <file...> [--actionlint]
        Structural lint of GitHub Actions YAML (on-quoting, pins, permissions).
        With --actionlint, also run actionlint when installed and SAY so.

GATE OPTIONS (check / gate)
  --policy <file>        Required. policy.json to evaluate.
  --baseline <file>      Baseline for delta gating (block-new-findings).
  --fail-on <severity>   Override the fail-on-severity threshold.
  --allow-missing        Downgrade NOT-RUN/unreadable stages to logged
                         warnings. Explicit opt-in only; never the default.
  --format table|json|md Output format (default table).
  --output <file>        Write rendered output to a file.
  --quiet                Compact table output (top violations only).
  --no-color             Disable ANSI colors (also forced when piped).
  --yes                  Non-interactive safe default (currently no-op).

EXIT CODES
  0  policy satisfied
  1  policy violated / lint findings / stage issues
  2  usage error OR unauditable result (missing tool, unparseable or absent
     report, unreadable baseline, invalid policy). The gate never exits 0
     when it could not actually inspect the evidence.
`;

interface GateOpts {
  policy: string;
  baseline?: string;
  failOn?: Severity;
  allowMissing: boolean;
  format: "table" | "json" | "md";
  output?: string;
  quiet: boolean;
  color: boolean;
}

interface ParsedArgs {
  pos: string[];
  flags: Map<string, string | boolean>;
}

/** Tiny flag parser. Unknown flags are an error: a typo must not silently
 *  change what a gate checked. */
function parseArgs(argv: string[], valueFlags: Set<string>): ParsedArgs {
  const pos: string[] = [];
  const flags = new Map<string, string | boolean>();
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--") {
      pos.push(...argv.slice(i + 1));
      break;
    }
    if (a.startsWith("--")) {
      const eq = a.indexOf("=");
      const name = eq >= 0 ? a.slice(2, eq) : a.slice(2);
      if (!valueFlags.has(name) && !COMMON_FLAGS.has(name)) fail(`unknown option --${name} (see --help)`);
      if (valueFlags.has(name)) {
        const val = eq >= 0 ? a.slice(eq + 1) : argv[++i];
        if (val === undefined || (val.startsWith("--") && valueFlags.has(name))) fail(`option --${name} requires a value`);
        flags.set(name, val);
      } else {
        if (eq >= 0) fail(`--${name} is a boolean flag`);
        flags.set(name, true);
      }
    } else if (a === "-h") {
      flags.set("help", true);
    } else if (a === "-V") {
      flags.set("version", true);
    } else if (a.startsWith("-") && a.length > 1) {
      fail(`unknown option ${a} (see --help)`);
    } else {
      pos.push(a);
    }
  }
  return { pos, flags };
}

const COMMON_FLAGS = new Set([
  "help", "version", "no-color", "quiet", "yes",
  "allow-missing", "force", "hooks", "actionlint", "docker", "write", "check",
]);
const GATE_VALUE_FLAGS = new Set(["policy", "baseline", "fail-on", "format", "output", "write-baseline"]);
const SEVERITY_WORDS: Severity[] = ["critical", "high", "medium", "low", "info"];

function fail(msg: string): never {
  process.stderr.write(`${PROG}: ${msg}\n`);
  process.exit(2);
}

function getStr(flags: Map<string, string | boolean>, name: string): string | undefined {
  const v = flags.get(name);
  return typeof v === "string" ? v : undefined;
}

function parseGateOpts(cmd: string, flags: Map<string, string | boolean>): GateOpts {
  const policy = getStr(flags, "policy");
  if (!policy) fail(`${cmd} requires --policy <file>`);
  const failOn = getStr(flags, "fail-on");
  if (failOn && !SEVERITY_WORDS.includes(failOn as Severity)) fail(`--fail-on must be one of: ${SEVERITY_WORDS.join(", ")}`);
  const format = getStr(flags, "format") ?? "table";
  if (!["table", "json", "md"].includes(format)) fail(`--format must be table|json|md, got "${format}"`);
  return {
    policy: policy!,
    baseline: getStr(flags, "baseline"),
    failOn: failOn as Severity | undefined,
    allowMissing: flags.get("allow-missing") === true,
    format: format as GateOpts["format"],
    output: getStr(flags, "output"),
    quiet: flags.get("quiet") === true,
    color: flags.get("no-color") !== true && !!process.stdout.isTTY,
  };
}

/** Recursively list files under a directory (sorted, deterministic). */
async function listFiles(dir: string): Promise<string[]> {
  const out: string[] = [];
  const entries = await readdir(dir, { withFileTypes: true });
  for (const e of entries.sort((a, b) => a.name.localeCompare(b.name))) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) out.push(...(await listFiles(p)));
    else if (e.isFile()) out.push(p);
  }
  return out;
}

interface EvidenceClass {
  file: string;
  kind: "report" | "attestation" | "skip";
  attestation?: { file: string; signer?: string; hasSignature: boolean };
}

/** Attestations are evidence, not findings reports: classify JSON shapes
 *  before handing files to the report readers. */
async function classify(file: string): Promise<EvidenceClass> {
  try {
    const doc = JSON.parse(await readFile(file, "utf8")) as Record<string, unknown>;
    const pt = typeof doc.predicateType === "string" ? doc.predicateType : "";
    const inToto = typeof doc._type === "string" && doc._type.includes("in-toto");
    if (pt.includes("sigstore") || pt.includes("provenance") || (inToto && "signature" in doc) || (typeof doc.signature === "string" && !!doc.signed_with)) {
      const sig = doc.signature;
      const hasSignature = !!sig && (typeof sig !== "object" || Object.keys(sig as object).length > 0);
      return { file, kind: "attestation", attestation: { file, signer: typeof doc.signer === "string" ? doc.signer : undefined, hasSignature } };
    }
  } catch {
    /* not JSON — let the readers produce the canonical parse error */
  }
  return { file, kind: "report" };
}

interface LoadOutcome {
  reports: LoadedReport[];
  artifacts: ArtifactEvidence;
  fatal: { file: string; message: string }[];
  attestationFiles: string[];
}

async function loadEvidence(files: string[]): Promise<LoadOutcome> {
  const reports: LoadedReport[] = [];
  const artifacts: ArtifactEvidence = { sbomFiles: [], sbomFormat: [], attestations: [], scannedCounts: {} };
  const fatal: LoadOutcome["fatal"] = [];
  const attestationFiles: string[] = [];
  for (const f of files) {
    const cls = await classify(f);
    if (cls.kind === "attestation" && cls.attestation) {
      artifacts.attestations.push(cls.attestation);
      attestationFiles.push(f);
      continue;
    }
    try {
      // Reports written by `run`/CI follow "<stage>.<tool>.*" naming; use the
      // prefix as the default stage so a finding-free report still attests to
      // its own stage instead of falling back to sast.
      const prefix = path.basename(f).toLowerCase().split(".")[0] as Stage;
      const r = await loadReportFile(f, isStage(prefix) ? { defaultStage: prefix } : {});
      reports.push(r);
      if (r.format === "cyclonedx") {
        artifacts.sbomFiles.push(f);
        if (!artifacts.sbomFormat.includes("cyclonedx")) artifacts.sbomFormat.push("cyclonedx");
      }
      if (typeof r.scanned === "number") {
        artifacts.scannedCounts[r.stage] = Math.max(artifacts.scannedCounts[r.stage] ?? 0, r.scanned);
      }
    } catch (err) {
      const msg = err instanceof ReportError || err instanceof Error ? err.message : String(err);
      fatal.push({ file: f, message: msg });
      // Also surface the stage as a failed report so the stage matrix shows WHY.
      const stage: Stage = (["secrets", "deps", "sast", "container", "iac"].find((s) => path.basename(f).startsWith(s + ".")) ?? "policy") as Stage;
      reports.push({
        file: path.basename(f), format: "secops-normalised", stage,
        tool: path.basename(f).split(".")[1] ?? "unknown",
        findings: [], status: "failed", reason: `unreadable report: ${msg}`,
      });
    }
  }
  return { reports, artifacts, fatal, attestationFiles };
}

async function emit(verdict: Verdict, opts: GateOpts): Promise<number> {
  const p = new Palette(opts.color);
  let text: string;
  if (opts.format === "json") text = verdictToJson(verdict);
  else if (opts.format === "md") text = renderMarkdown(verdict);
  else text = renderTable(verdict, p, { color: opts.color, quiet: opts.quiet });
  if (opts.output) {
    await writeFile(opts.output, text.endsWith("\n") ? text : text + "\n", "utf8");
    process.stderr.write(`${PROG}: wrote ${opts.output}\n`);
  } else {
    process.stdout.write(text + "\n");
  }
  return verdict.exitCode;
}

async function commandCheckGate(cmd: "check" | "gate", argv: string[]): Promise<number> {
  const parsed = parseArgs(argv, GATE_VALUE_FLAGS);
  const flags = parsed.flags;
  const pos = parsed.pos;
  const opts = parseGateOpts(cmd, flags);
  const writeBaseline = getStr(flags, "write-baseline");

  let files: string[] = [];
  for (const a of pos) {
    try {
      const st = await stat(a);
      if (st.isDirectory()) files.push(...(await listFiles(a)));
      else files.push(a);
    } catch {
      if (!(await exists(a))) fail(`${cmd}: input not found: ${a}`);
    }
  }
  files = [...new Set(files)];
  if (files.length === 0) fail(`${cmd}: no report files given — a gate with no evidence cannot pass (fail closed)`);

  let policy;
  try {
    policy = await loadPolicy(opts.policy);
  } catch (e) {
    if (e instanceof PolicyError) {
      process.stderr.write(`${PROG}: ${e.message}\n`);
      for (const h of e.hints) process.stderr.write(`  hint: ${h}\n`);
      return 2;
    }
    throw e;
  }

  let baseline: BaselineData | null = null;
  if (opts.baseline) {
    try {
      baseline = await loadBaseline(opts.baseline);
    } catch (e) {
      fail(`${cmd}: cannot load baseline: ${(e as Error).message}`);
    }
  }

  const { reports, artifacts, fatal } = await loadEvidence(files);

  if (writeBaseline) {
    await writeFile(writeBaseline, JSON.stringify(buildBaseline(reports), null, 2) + "\n", "utf8");
    process.stderr.write(`${PROG}: baseline written to ${writeBaseline} (${buildBaseline(reports).entries.length} entries)\n`);
  }

  const verdict = evaluatePolicy(policy, reports, {
    failOn: opts.failOn,
    baseline,
    artifacts,
    allowMissing: opts.allowMissing,
  });

  // CLI-level fail-closed rule: an input file we could not read/parse makes
  // the whole verdict unauditable (exit 2), even if the policy happens to be
  // satisfied by the files that DID parse. --allow-missing downgrades this to
  // an explicit logged warning.
  if (fatal.length) {
    if (opts.allowMissing) {
      verdict.warnings.push(...fatal.map((f) => `--allow-missing override: unreadable report ${path.basename(f.file)} (${f.message})`));
    } else {
      for (const f of fatal) {
        const v: Violation = {
          rule: "report-unreadable",
          severity: "high",
          message: `${path.basename(f.file)}: ${f.message}`,
          detail: "Fail-closed: an unparseable or absent report is not evidence of safety.",
        };
        verdict.violations.unshift(v);
      }
      verdict.exitCode = 2;
      verdict.status = "error";
    }
  }
  return emit(verdict, opts);
}

async function exists(p: string): Promise<boolean> {
  try {
    await stat(p);
    return true;
  } catch {
    return false;
  }
}

async function commandInit(argv: string[]): Promise<number> {
  const { pos, flags } = parseArgs(argv, new Set(["dir", "policy"]));
  if (pos.length) fail(`init takes no positional arguments (use --dir); got: ${pos.join(" ")}`);
  const target = getStr(flags, "dir") ?? ".";
  const res = await initRepo(target, {
    force: flags.get("force") === true,
    hooks: flags.get("hooks") === true,
    policyName: getStr(flags, "policy"),
  });
  const root = path.resolve(target);
  process.stdout.write(`secops-pipeline init — ${root}\n`);
  for (const f of res.files) {
    const mark = f.action === "created" ? "+ created  " : f.action === "overwritten" ? "~ overwrote" : "= skipped  ";
    process.stdout.write(`  ${mark}  ${f.target} (${f.lines} lines${f.action === "skipped-exists" ? ", exists — use --force" : ""})\n`);
  }
  for (const i of res.lintIssues) {
    process.stdout.write(`  lint ${i.severity}: ${i.file}: ${i.message}\n`);
  }
  const errs = res.lintIssues.filter((i) => i.severity === "error").length;
  if (errs) {
    process.stderr.write(`${PROG}: init wrote files with ${errs} workflow lint error(s) — templates are broken, report upstream\n`);
    return 2;
  }
  process.stdout.write(`\nNext: commit the files, then tune policy.json (schema copy written as policy.schema.json).\n`);
  return 0;
}

async function commandRun(argv: string[]): Promise<number> {
  const { pos, flags } = parseArgs(argv, new Set(["dir", "out-dir", "image"]));
  if (pos.length === 0) fail("run needs at least one stage: secrets deps sast container iac policy");
  const stages = parseStageList(pos);
  if (!Array.isArray(stages)) fail((stages as { error: string }).error);
  for (const s of stages as Stage[]) if (!isStage(s)) fail(`unknown stage "${s}"`);
  const dir = path.resolve(getStr(flags, "dir") ?? ".");
  const outDir = path.resolve(getStr(flags, "out-dir") ?? path.join(dir, "secops-reports"));
  const color = flags.get("no-color") !== true && !!process.stdout.isTTY;
  const p = new Palette(color);
  process.stdout.write(`secops-pipeline run — dir ${dir} -> reports ${outDir}\n`);
  let bad = 0;
  for (const stage of stages as Stage[]) {
    const r = await runStage(stage, dir, outDir, { image: getStr(flags, "image"), useDocker: flags.get("docker") === true });
    const label = r.status === "ok" ? p.ok("ok     ") : r.status === "not-run" ? p.warn("NOT-RUN") : p.bad("failed ");
    process.stdout.write(`  ${stage.padEnd(10)} ${label}  ${r.tool}${r.reason ? "  — " + r.reason : ""}\n`);
    if (r.status !== "ok") bad++;
  }
  process.stdout.write(`\nreports in ${outDir}\n`);
  if (bad) process.stdout.write(`${bad} stage(s) did not produce an ok report — the gate will fail closed on them unless --allow-missing is set.\n`);
  return bad ? 1 : 0;
}

async function commandExplain(argv: string[]): Promise<number> {
  const { pos } = parseArgs(argv, new Set());
  if (pos.length > 1) fail("explain takes at most one rule type");
  const types = pos.length ? [pos[0]] : RULE_DOCS.map((r) => r.type);
  for (const t of types) {
    const doc = RULE_DOCS.find((r) => r.type === t);
    if (!doc) fail(`unknown rule type "${t}" — choose from: ${RULE_DOCS.map((r) => r.type).join(", ")}`);
    const d = doc!;
    process.stdout.write(`## ${d.type}\n${d.summary}\n\nWhy: ${d.why}\n\nFails when:\n`);
    for (const f of d.failsWhen) process.stdout.write(`  - ${f}\n`);
    process.stdout.write("\nOptions:\n");
    for (const o of d.options) process.stdout.write(`  ${o.name}${o.required ? " (required)" : ""} — ${o.note}\n`);
    process.stdout.write("\n");
  }
  return 0;
}

async function commandDocs(argv: string[]): Promise<number> {
  const { flags, pos } = parseArgs(argv, new Set());
  if (pos.length) fail("docs takes no positional arguments (--write or --check)");
  const write = flags.get("write") === true;
  const check = flags.get("check") === true;
  if (!write && !check) fail("docs needs --write or --check");
  if (write) {
    for (const f of await writeDocs(await generateDocs())) process.stdout.write(`wrote ${f}\n`);
    return 0;
  }
  const stale = await checkDocsStale();
  if (stale.length) {
    process.stderr.write(`${PROG}: generated docs are stale: ${stale.join(", ")} — run \`npm run docs:generate\`\n`);
    return 1;
  }
  process.stdout.write("generated docs are current\n");
  return 0;
}

async function commandLintWorkflows(argv: string[]): Promise<number> {
  const { pos, flags } = parseArgs(argv, new Set());
  if (pos.length === 0) fail("lint-workflows needs at least one YAML file");
  let errors = 0;
  let warnings = 0;
  for (const f of pos) {
    for (const i of await lintWorkflowFile(f)) {
      process.stdout.write(`${i.severity}: ${i.file}: ${i.message}\n`);
      if (i.severity === "error") errors++;
      else warnings++;
    }
  }
  if (flags.get("actionlint") === true) {
    const al = runActionlint(pos);
    process.stdout.write(al.used ? `actionlint: ${al.output}` : `actionlint: not used — ${al.output}\n`);
    if (al.used && al.exitCode !== 0) errors++;
  }
  process.stdout.write(`lint-workflows: ${pos.length} file(s), ${errors} error(s), ${warnings} warning(s)\n`);
  return errors ? 1 : 0;
}

async function main(): Promise<number> {
  const argv = process.argv.slice(2);
  if (argv.length === 0) {
    process.stderr.write(USAGE);
    return 2;
  }
  const [cmd] = argv;
  const rest = argv.slice(1);
  if (cmd === "--help" || cmd === "-h" || cmd === "help") {
    process.stdout.write(USAGE);
    return 0;
  }
  if (cmd === "--version" || cmd === "-V" || cmd === "version") {
    const pkg = JSON.parse(await readFile(path.join(PKG_ROOT, "package.json"), "utf8")) as { version: string; name: string };
    process.stdout.write(`${pkg.name} ${pkg.version}\n`);
    return 0;
  }
  switch (cmd) {
    case "init":
      return commandInit(rest);
    case "check":
    case "gate":
      return commandCheckGate(cmd, rest);
    case "run":
      return commandRun(rest);
    case "explain":
      return commandExplain(rest);
    case "docs":
      return commandDocs(rest);
    case "lint-workflows":
      return commandLintWorkflows(rest);
    default:
      process.stderr.write(`${PROG}: unknown command "${cmd}"\n\n`);
      process.stderr.write(USAGE);
      return 2;
  }
}

main().then(
  (code) => {
    process.exitCode = code;
  },
  (err) => {
    process.stderr.write(`${PROG}: internal error: ${(err as Error)?.stack ?? err}\n`);
    process.exitCode = 2;
  },
);
