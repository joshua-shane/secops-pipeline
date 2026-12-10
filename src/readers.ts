/**
 * Report readers: convert third-party tool output into the normalised format.
 *
 * The gate consumes files, never exit codes: if a tool exits 0 but its report
 * contains a critical finding, the gate fails; if a tool exits non-zero but
 * produced a parseable report, the report is still evaluated.
 *
 * Supported inputs (auto-detected by document shape):
 *   SARIF 2.1.0 · CycloneDX JSON (vulns + components) · trivy JSON ·
 *   grype JSON · npm audit JSON · secops-pipeline's own normalised reports.
 */
import { readFile } from "node:fs/promises";
import * as path from "node:path";
import {
  fingerprintOf,
  type Finding,
  type ReportFormat,
  type Severity,
  type Stage,
  type LoadedReport,
} from "./types.js";
import { isStage } from "./types.js";

export class ReportError extends Error {}

type J = Record<string, unknown>;

function asObj(v: unknown): J | null {
  return v && typeof v === "object" && !Array.isArray(v) ? (v as J) : null;
}
function asArr(v: unknown): unknown[] {
  return Array.isArray(v) ? v : [];
}
function str(v: unknown): string | undefined {
  return typeof v === "string" && v.length ? v : undefined;
}

/** Map free-form severity strings from any tool onto our five levels. */
export function mapSeverity(raw: unknown, fallback: Severity = "medium"): Severity {
  const s = (str(raw) ?? "").toLowerCase().trim();
  switch (s) {
    case "critical": return "critical";
    case "high":
    case "severe":
    case "serious":
    case "major": return "high";
    case "moderate":
    case "medium": return "medium";
    case "low":
    case "minor": return "low";
    case "info":
    case "informational":
    case "none":
    case "negligible": return "info";
    default: return fallback;
  }
}

/** CVSS 0-10 base score to severity, per GitHub's security-severity convention. */
export function severityFromCvss(score: unknown): Severity | null {
  const n = typeof score === "string" ? Number(score) : score;
  if (typeof n !== "number" || !Number.isFinite(n)) return null;
  if (n >= 9) return "critical";
  if (n >= 7) return "high";
  if (n >= 4) return "medium";
  if (n > 0) return "low";
  return "info";
}

const STAGE_RULE_HINTS: { match: RegExp; stage: Stage }[] = [
  { match: /(secret|credential|token|gitleaks|trufflehog)/i, stage: "secrets" },
  { match: /(CVE-\d{4}-\d+|GHSA-\w{4}-\w{4}-\w{4}|sonatype|osv|npm.audit|dependency)/i, stage: "deps" },
  { match: /(semgrep|codeql|bandit|gosec|sast|injection|taint)/i, stage: "sast" },
  { match: /(image|container|docker|layer|baseimage)/i, stage: "container" },
  { match: /(terraform|cf|cloudformation|kubernetes|k8s|iac|checkov|tfsec)/i, stage: "iac" },
];

function guessStage(tool: string, ruleId: string | undefined, fallback: Stage): Stage {
  const hay = `${tool} ${ruleId ?? ""}`;
  for (const { match, stage } of STAGE_RULE_HINTS) if (match.test(hay)) return stage;
  return fallback;
}

// ---------------------------------------------------------------- SARIF ----

export interface SarifParseOptions {
  /** Stage to attribute when rule/tool hints are inconclusive. */
  defaultStage?: Stage;
}

/**
 * SARIF 2.1.0 -> findings. Severity resolution order (most authoritative
 * first): rule property security-severity (CVSS), then result level, then
 * rule defaultLevel, then tool hint. A finding with no severity signal at all
 * is kept as "info" — never dropped, because dropped findings fake a greener
 * result than the data supports.
 */
export function parseSarif(doc: J, file: string, opts: SarifParseOptions = {}): LoadedReport {
  if (str(doc.version) !== "2.1.0" || !Array.isArray(doc.runs)) {
    throw new ReportError(`${file}: not a SARIF 2.1.0 document (version=${JSON.stringify(doc.version)})`);
  }
  const findings: Finding[] = [];
  const notes: string[] = [];
  let toolName = "sarif";
  for (const runV of doc.runs) {
    const run = asObj(runV) ?? {};
    const driver = asObj(asObj(run.tool)?.driver) ?? {};
    const driverName = str(driver.name) ?? toolName;
    if (toolName === "sarif") toolName = driverName;
    const rules = new Map<string, J>();
    for (const r of asArr(driver.rules)) {
      const rule = asObj(r);
      const id = rule && str(rule.id);
      if (rule && id) rules.set(id, rule);
    }
    for (const resV of asArr(run.results)) {
      const res = asObj(resV) ?? {};
      const ruleId = str(str(res.ruleId)) ?? undefined;
      const rule = (ruleId ? rules.get(ruleId) : undefined) ?? {};
      const props = asObj(rule.properties) ?? asObj(res.properties) ?? {};
      const securitySeverity = severityFromCvss(props["security-severity"]);
      const level = str(res.level) ?? str(rule.defaultLevel);
      let severity: Severity;
      if (securitySeverity) severity = securitySeverity;
      else if (level === "error") severity = "high";
      else if (level === "warning") severity = "medium";
      else if (level === "note") severity = "low";
      else severity = "info";
      const message = str(asObj(res.message)?.text) ?? str(res.message) ?? ruleId ?? "SARIF result";
      const location = firstLocation(res);
      const stage = guessStage(driverName, ruleId, opts.defaultStage ?? "sast");
      const id = ruleId ?? `${driverName}:${hash(message).slice(0, 8)}`;
      findings.push({
        id,
        fingerprint: fingerprintOf(stage, id, location ?? "-"),
        title: truncate(message, 160),
        severity,
        stage,
        tool: driverName,
        resource: location,
        location,
        rawSeverity: level,
      });
    }
  }
  return {
    file: path.basename(file),
    format: "sarif",
    stage: dominantStage(findings, opts.defaultStage ?? "sast"),
    tool: toolName,
    findings,
    status: "ok",
    notes,
  };
}

function firstLocation(res: J): string | undefined {
  const locs = asArr(res.locations);
  const first = asObj(locs[0]);
  const phys = asObj(first?.physicalLocation);
  const art = str(asObj(phys?.artifactLocation)?.uri);
  if (!art) return undefined;
  const line = asObj(phys?.region)?.startLine;
  return typeof line === "number" ? `${art}:${line}` : art;
}

// ----------------------------------------------------------- CycloneDX ----

/**
 * CycloneDX JSON -> findings. Vulnerabilities[] carries advisories; the
 * direct-vs-transitive distinction is taken from component properties
 * (`secops:transitive`), an `evidence.occurrences` scope, or a dependency
 * graph check: a component nothing depends on and that is not a root is
 * transitive. Unknown is treated as transitive = false (direct) because
 * misclassifying direct findings as transitive would loosen caps.
 */
export function parseCyclonedx(doc: J, file: string, opts: SarifParseOptions = {}): LoadedReport {
  if (str(doc.bomFormat) !== "CycloneDX") {
    throw new ReportError(`${file}: not a CycloneDX document (bomFormat=${JSON.stringify(doc.bomFormat)})`);
  }
  const findings: Finding[] = [];
  const components = new Map<string, J>();
  for (const c of asArr(doc.components)) {
    const comp = asObj(c);
    const ref = (comp && str(comp["bom-ref"])) ?? (comp ? `${str(comp.group) ?? ""}:${str(comp.name) ?? "?"}@${str(comp.version) ?? ""}` : null);
    if (comp && ref) components.set(ref, comp);
  }
  const rootDeps = new Set<string>();
  const hasDepGraph = Array.isArray(doc.dependencies) && (doc.dependencies as unknown[]).length > 0;
  for (const d of asArr(doc.dependencies)) {
    const dep = asObj(d);
    if (dep && str(dep.ref) === "") {
      for (const r of asArr(dep.dependsOn)) if (typeof r === "string") rootDeps.add(r);
    }
  }
  for (const v of asArr(doc.vulnerabilities)) {
    const vuln = asObj(v) ?? {};
    const src = asObj(vuln.source);
    const id = str(vuln.id) ?? (src && str(src.name) ? `${str(src.name)}:${str(vuln.id) ?? findings.length + 1}` : `vuln-${findings.length + 1}`);
    const rating = asObj(asArr(vuln.ratings)[0]) ?? {};
    let severity: Severity | null =
      mapSeverityOrNull(rating.severity) ??
      severityFromCvss(rating.score);
    const affects = asArr(vuln.affects);
    const target = affects.length ? str(asObj(affects[0])?.ref) : undefined;
    const comp = target ? components.get(target) : undefined;
    const pkgName = comp ? fullName(comp) : target ?? "unknown-component";
    const transitive = transitivityOf(comp, target, rootDeps, hasDepGraph);
    const recommend = str(vuln.detail)?.match(/fixed in ([^.\n]+)/i)?.[1] ?? str(vuln.recommendation);
    findings.push({
      id: id ?? `vuln-${findings.length + 1}`,
      fingerprint: fingerprintOf("deps", id ?? pkgName, pkgName),
      title: `${pkgName}: ${truncate(str(vuln.description) ?? id ?? "CycloneDX vulnerability", 120)}`,
      severity: severity ?? "medium",
      stage: "deps",
      tool: str(asObj(vuln.source)?.name) ?? "cyclonedx",
      resource: pkgName,
      transitive,
      installed: comp ? str(comp.version) : undefined,
      fixedIn: recommend,
      fixAvailable: !!recommend,
    });
  }
  return {
    file: path.basename(file),
    format: "cyclonedx",
    stage: "deps",
    tool: "cyclonedx",
    findings,
    status: "ok",
    notes: [`${asArr(doc.components).length} components inventoried`],
    ...(opts.defaultStage ? { stage: opts.defaultStage } : {}),
  };
}

function fullName(comp: J): string {
  const g = str(comp.group);
  const n = str(comp.name) ?? "?";
  return g ? `${g}/${n}` : n;
}

function mapSeverityOrNull(raw: unknown): Severity | null {
  const s = str(raw)?.toLowerCase();
  if (!s) return null;
  const mapped = mapSeverity(s, "" as Severity);
  return (["critical", "high", "medium", "low", "info"] as string[]).includes(mapped) ? mapped : null;
}

function transitivityOf(comp: J | undefined, ref: string | undefined, rootDeps: Set<string>, hasDepGraph: boolean): boolean {
  const props = asObj(comp?.properties);
  if (props) {
    for (const p of asArr(props)) {
      const pp = asObj(p);
      if (pp && str(pp.name) === "secops:transitive") return str(pp.value) === "true";
    }
  }
  const scope = str(comp?.scope);
  if (scope === "required") return false;
  if (scope === "optional") return true;
  if (hasDepGraph && ref) return !rootDeps.has(ref);
  return false;
}

// --------------------------------------------------------------- trivy ----

const TRIVY_SEVERITY_MAP: Record<string, Severity> = {
  CRITICAL: "critical", HIGH: "high", MEDIUM: "medium", LOW: "low", UNKNOWN: "info",
};

/** trivy JSON (`trivy image|fs|config --format json`) -> findings. */
export function parseTrivy(doc: J, file: string): LoadedReport {
  if (!("SchemaVersion" in doc) || !Array.isArray(doc.Results)) {
    throw new ReportError(`${file}: not a trivy JSON report (missing SchemaVersion/Results)`);
  }
  const findings: Finding[] = [];
  if (doc.Results === null) {
    return { file: path.basename(file), format: "trivy", stage: "container", tool: "trivy", findings, status: "ok", notes: ["trivy reported no results (null)"] };
  }
  for (const rV of doc.Results) {
    const r = asObj(rV) ?? {};
    const target = str(r.Target) ?? "unknown-target";
    const isMisconfig = Array.isArray(r.MisconfigSummary) || targetIsConfig(target);
    const stage: Stage = isMisconfig ? "iac" : looksLikeImage(target) ? "container" : "deps";
    for (const v of asArr(r.Vulnerabilities)) {
      const vuln = asObj(v) ?? {};
      const id = str(vuln.VulnerabilityID) ?? "UNKNOWN";
      const pkg = str(vuln.PkgName) ?? target;
      const isContainer = stage === "container";
      const pkgPath = str(vuln.PkgPath);
      // Only nested-install paths prove transitivity; a manifest path says
      // nothing, so leave unknown as undefined rather than guessing.
      const transitive = isContainer || !pkgPath
        ? undefined
        : /[\\/](node_modules|site-packages|vendor)[\\/]/.test(pkgPath);
      findings.push({
        id,
        fingerprint: fingerprintOf(stage, id, `${target}:${pkg}`),
        title: `${pkg}@${str(vuln.InstalledVersion) ?? "?"}: ${truncate(str(vuln.Title) ?? id, 120)}`,
        severity: TRIVY_SEVERITY_MAP[str(vuln.Severity) ?? "UNKNOWN"] ?? mapSeverity(vuln.Severity, "medium"),
        stage,
        tool: "trivy",
        resource: `${target}/${pkg}`,
        installed: str(vuln.InstalledVersion),
        fixedIn: str(vuln.FixedVersion),
        fixAvailable: !!str(vuln.FixedVersion),
        transitive,
        location: str(vuln.PkgPath),
      });
    }
    for (const m of asArr(r.MisconfigSummary ?? r.MisconfigResults)) {
      const mis = asObj(m) ?? {};
      const id = str(mis.ID) ?? str(mis.RuleID) ?? "misconfig";
      findings.push({
        id,
        fingerprint: fingerprintOf("iac", id, target),
        title: truncate(str(mis.Description) ?? id, 160),
        severity: TRIVY_SEVERITY_MAP[str(mis.Severity) ?? "UNKNOWN"] ?? "medium",
        stage: "iac",
        tool: "trivy",
        resource: target,
      });
    }
    for (const s of asArr(r.Secrets ?? r.SecretVulnerabilities)) {
      const sec = asObj(s) ?? {};
      const id = str(sec.RuleID) ?? "secret";
      findings.push({
        id,
        fingerprint: fingerprintOf("secrets", id, target),
        title: truncate(str(sec.Description) ?? id, 160),
        severity: TRIVY_SEVERITY_MAP[str(sec.Severity) ?? "UNKNOWN"] ?? "high",
        stage: "secrets",
        tool: "trivy",
        resource: target,
        location: str(sec.FilePath ?? sec.StartLine ? `${String(sec.FilePath ?? "")}:${String(sec.StartLine ?? "")}` : undefined),
      });
    }
  }
  return {
    file: path.basename(file),
    format: "trivy",
    stage: dominantStage(findings, "container"),
    tool: "trivy",
    findings,
    status: "ok",
  };
}

function looksLikeImage(target: string): boolean {
  return /[:@]|\.tar$|docker|image|\.apk|\.deb$/i.test(target) && !/\.(json|lock|txt|toml|mod)$/i.test(target);
}
function targetIsConfig(target: string): boolean {
  return /\.(tf|yaml|yml|json|tpl)$|Config/i.test(target);
}

// --------------------------------------------------------------- grype ----

const GRYPE_SEVERITY_MAP: Record<string, Severity> = {
  Critical: "critical", High: "high", Medium: "medium", Low: "low", Negligible: "info", Unknown: "info",
};

/** grype JSON (`grype ... -o json`) -> findings. */
export function parseGrype(doc: J, file: string): LoadedReport {
  if (!Array.isArray(doc.matches) || !asObj(doc.descriptor)) {
    throw new ReportError(`${file}: not a grype JSON report (missing matches[]/descriptor)`);
  }
  const findings: Finding[] = [];
  const sourceDesc = str(asObj(doc.source)?.type) ?? "";
  const stage: Stage = /image|registry|docker-archive|podman/i.test(sourceDesc) ? "container" : "deps";
  for (const mV of doc.matches) {
    const m = asObj(mV) ?? {};
    const vuln = asObj(m.vulnerability) ?? {};
    const artifact = asObj(m.artifact) ?? {};
    const id = str(vuln.id) ?? "UNKNOWN";
    const pkg = str(artifact.name) ?? "unknown-package";
    const fix = asObj(vuln.fix) ?? {};
    const state = str(fix.state);
    findings.push({
      id,
      fingerprint: fingerprintOf(stage, id, pkg),
      title: `${pkg}@${str(artifact.version) ?? "?"}: ${id}`,
      severity: GRYPE_SEVERITY_MAP[str(vuln.severity) ?? "Unknown"] ?? mapSeverity(vuln.severity, "medium"),
      stage,
      tool: "grype",
      resource: pkg,
      installed: str(artifact.version),
      fixedIn: str(asObj(asArr(fix.versions)[0])?.value) ?? undefined,
      fixAvailable: state === "fixed",
      transitive: str(artifact.type) === "java-archive" ? true : undefined,
    });
  }
  return { file: path.basename(file), format: "grype", stage, tool: "grype", findings, status: "ok" };
}

// ------------------------------------------------------------ npm audit ----

const ADVISORY_SEVERITY: Record<string, Severity> = {
  critical: "critical", high: "high", moderate: "medium", low: "low", info: "info", block: "critical",
};

/**
 * npm audit --json (both v7+ "via" object form and legacy string form) ->
 * findings. `isDirect` from the report distinguishes direct from transitive;
 * missing data defaults to transitive (npm only reports direct=true for
 * top-level packages).
 */
export function parseNpmAudit(doc: J, file: string): LoadedReport {
  const vulns = asObj(doc.vulnerabilities);
  // Original code was `"via" in Object.values(vulns)[0] ?? {}`, which parses as
  // ("via" in values[0]) ?? {} — the ?? guard was dead and `in undefined`
  // threw a raw TypeError for an empty vulnerabilities map. Guard the entry
  // itself so the intended fallback ({}) applies and invalid input reports
  // ReportError instead of crashing.
  const firstVuln = vulns ? asObj(Object.values(vulns)[0]) ?? {} : {};
  if (!vulns || (!("via" in firstVuln) && !Array.isArray(doc.advisories))) {
    throw new ReportError(`${file}: not an npm audit JSON report (no vulnerabilities[].via and no advisories[])`);
  }
  const findings: Finding[] = [];
  const visit = (name: string, entry: J, seen: Set<string>) => {
    if (seen.has(name)) return;
    seen.add(name);
    const via = asArr(entry.via);
    for (const v of via) {
      const adv = asObj(v);
      // npm reports `source` as a numeric advisory id — a str() check here
      // silently dropped every advisory, faking a greener result than the
      // data supports. Presence test only, whatever the JSON type.
      if (adv && adv.source !== undefined) {
        const id = str(adv.url)?.match(/GHSA-[\w-]+/)?.[0] ?? str(adv.title) ?? `npm-${adv.source}`;
        findings.push({
          id,
          fingerprint: fingerprintOf("deps", id, name),
          title: `${name}: ${truncate(str(adv.title) ?? id, 120)}`,
          severity: ADVISORY_SEVERITY[str(adv.severity) ?? ""] ?? "medium",
          stage: "deps",
          tool: "npm-audit",
          resource: name,
          transitive: entry.isDirect === false || entry.isDirect === undefined,
          fixAvailable: str(entry.fixAvailable) !== undefined ? entry.fixAvailable !== false : undefined,
          installed: str(entry.range),
          fixedIn: str(adv.fixAvailable) ?? undefined,
        });
      } else if (typeof v === "string") {
        visit(v, asObj(vulns[v]) ?? {}, seen); // nested transitive advisory
      }
    }
  };
  for (const [name, eV] of Object.entries(vulns)) {
    const entry = asObj(eV) ?? {};
    const sev = ADVISORY_SEVERITY[str(entry.severity) ?? ""] ?? "medium";
    void sev;
    visit(name, entry, new Set());
  }
  const dedup = new Map<string, Finding>();
  for (const f of findings) if (!dedup.has(f.fingerprint)) dedup.set(f.fingerprint, f);
  return {
    file: path.basename(file),
    format: "npm-audit",
    stage: "deps",
    tool: "npm-audit",
    findings: [...dedup.values()],
    status: "ok",
  };
}

// -------------------------------------------------- normalised (own) ------

export function parseNormalised(doc: J, file: string): LoadedReport {
  if (str(doc.tool) !== "secops-pipeline" || !("reportVersion" in doc)) {
    throw new ReportError(`${file}: not a secops-pipeline normalised report`);
  }
  const findings: Finding[] = asArr(doc.findings).map((fV, i) => {
    const f = asObj(fV) ?? {};
    const stage = (isStage(str(f.stage) ?? "") ? (str(f.stage) as Stage) : "sast");
    const id = str(f.id) ?? `finding-${i}`;
    return {
      id,
      fingerprint: str(f.fingerprint) ?? fingerprintOf(stage, id, str(f.resource)),
      title: str(f.title) ?? id,
      severity: (["critical", "high", "medium", "low", "info"].includes(str(f.severity) ?? "") ? str(f.severity) : "medium") as Severity,
      stage,
      tool: str(f.tool) ?? "unknown",
      resource: str(f.resource),
      location: str(f.location),
      transitive: typeof f.transitive === "boolean" ? f.transitive : undefined,
      fixAvailable: typeof f.fixAvailable === "boolean" ? f.fixAvailable : undefined,
      installed: str(f.installed),
      fixedIn: str(f.fixedIn),
      rawSeverity: str(f.rawSeverity),
    };
  });
  const statusRaw = str(doc.status) ?? "ok";
  const status = (["ok", "not-run", "failed", "skipped"].includes(statusRaw) ? statusRaw : "ok") as LoadedReport["status"];
  return {
    file: path.basename(file),
    format: "secops-normalised",
    stage: (isStage(str(doc.stage) ?? "") ? (str(doc.stage) as Stage) : dominantStage(findings, "sast")),
    tool: str(doc.toolName) ?? "secops-pipeline",
    findings,
    status,
    reason: str(doc.reason),
    scanned: typeof doc.scanned === "number" ? doc.scanned : undefined,
    notes: asArr(doc.notes).filter((n): n is string => typeof n === "string"),
  };
}

// -------------------------------------------------------------- shared ----

function dominantStage(findings: Finding[], fallback: Stage): Stage {
  const counts = new Map<Stage, number>();
  for (const f of findings) counts.set(f.stage, (counts.get(f.stage) ?? 0) + 1);
  let best = fallback;
  let n = 0;
  for (const [s, c] of counts) if (c > n) [best, n] = [s, c];
  return best;
}

function truncate(s: string, n: number): string {
  return s.length > n ? s.slice(0, n - 1) + "…" : s;
}

function hash(s: string): string {
  let h = 2166136261;
  for (let i = 0; i < s.length; i++) {
    h ^= s.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return (h >>> 0).toString(16).padStart(8, "0");
}

export function detectFormat(doc: J): ReportFormat | null {
  if (str(doc.version) === "2.1.0" && Array.isArray(doc.runs) && asObj(doc.runs[0])?.tool) return "sarif";
  if (str(doc.bomFormat) === "CycloneDX") return "cyclonedx";
  if (str(doc.tool) === "secops-pipeline" && "reportVersion" in doc) return "secops-normalised";
  if ("SchemaVersion" in doc && "Results" in doc) return "trivy";
  if (Array.isArray(doc.matches) && asObj(doc.descriptor)) return "grype";
  if (asObj(doc.vulnerabilities) && Object.values(doc.vulnerabilities as J).some((v) => asObj(v) && "via" in (asObj(v) ?? {}))) return "npm-audit";
  if (str(doc.SPDXID)?.startsWith("SPDXRef") && str(doc.spdxVersion)) return "cyclonedx"; // SPDX handled as SBOM elsewhere
  return null;
}

/** Read any supported report file and normalise it. */
export async function loadReportFile(file: string, opts: SarifParseOptions = {}): Promise<LoadedReport> {
  let doc: J;
  try {
    doc = JSON.parse(await readFile(file, "utf8")) as J;
  } catch (err) {
    throw new ReportError(`${file}: cannot read/parse JSON — ${(err as Error).message}`);
  }
  const format = detectFormat(doc);
  switch (format) {
    case "sarif": return parseSarif(doc, file, opts);
    case "cyclonedx": return parseCyclonedx(doc, file, opts);
    case "trivy": return parseTrivy(doc, file);
    case "grype": return parseGrype(doc, file);
    case "npm-audit": return parseNpmAudit(doc, file);
    case "secops-normalised": return parseNormalised(doc, file);
    default:
      throw new ReportError(
        `${file}: unrecognised report shape. Supported: SARIF 2.1.0, CycloneDX JSON, trivy JSON, grype JSON, npm audit JSON, secops-pipeline normalised JSON.`,
      );
  }
}
