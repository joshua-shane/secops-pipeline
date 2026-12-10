/**
 * Core data model for secops-pipeline.
 *
 * Every tool output (SARIF, CycloneDX, trivy, grype, npm audit) is converted
 * into NormalisedFinding; the policy engine only ever sees this shape. Nothing
 * outside this module should invent ad-hoc finding shapes.
 */

export type Severity = "critical" | "high" | "medium" | "low" | "info";

export const SEVERITY_ORDER: Record<Severity, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  info: 0,
};

export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];

export type Stage = "secrets" | "deps" | "sast" | "container" | "iac" | "policy";

export const STAGES: Stage[] = ["secrets", "deps", "sast", "container", "iac", "policy"];

export const STAGE_ORDER: Record<Stage, number> = {
  secrets: 0,
  deps: 1,
  sast: 2,
  container: 3,
  iac: 4,
  policy: 5,
};

export function isStage(v: string): v is Stage {
  return (STAGES as string[]).includes(v);
}

export function isSeverity(v: string): v is Severity {
  return (SEVERITIES as string[]).includes(v);
}

/** A single security finding in the normalised internal format. */
export interface Finding {
  /** Stable identity used for allowlisting and baselines: CVE id, rule id, or composite. */
  id: string;
  /** Deterministic fingerprint for baseline diffing (stage|id|resource). */
  fingerprint: string;
  title: string;
  severity: Severity;
  stage: Stage;
  /** Producing tool, e.g. "trivy", "semgrep", "npm-audit". */
  tool: string;
  /** Resource the finding applies to: file path, package name, container layer, ... */
  resource?: string;
  /** Dependency path, when the tool reports one. */
  path?: string[];
  /** True when the vulnerable package is reached only transitively. */
  transitive?: boolean;
  /** Whether the tool reports a fixed version. */
  fixAvailable?: boolean;
  /** Version info for dependency findings. */
  installed?: string;
  fixedIn?: string;
  /** Source line/loc reference for display. */
  location?: string;
  /** Original severity string from the tool when it deviates (e.g. SERIOUS). */
  rawSeverity?: string;
}

/** Status of one pipeline stage. */
export type StageStatus = "ok" | "not-run" | "failed" | "skipped";

export interface StageReport {
  stage: Stage;
  tool: string;
  status: StageStatus;
  /** Human-readable reason for non-ok status. */
  reason?: string;
  /** Exit code of the underlying tool, when it ran. */
  exitCode?: number;
  /** Path of the raw tool output file, when written. */
  rawFile?: string;
  startedAt?: string;
  finishedAt?: string;
  notes?: string[];
}

export type ReportFormat = "sarif" | "cyclonedx" | "trivy" | "grype" | "npm-audit" | "secops-normalised";

/** A loaded report: tool output converted into the normalised format. */
export interface LoadedReport {
  /** File it came from (basename ok). */
  file: string;
  format: ReportFormat;
  stage: Stage;
  tool: string;
  findings: Finding[];
  /** Stage status. Tool outputs are "ok" by definition; local runs may be not-run/failed. */
  status: StageStatus;
  reason?: string;
  notes?: string[];
  /** How many resources the tool reported scanning (for min-scanned rules). */
  scanned?: number;
}

export interface FingerprintSet {
  version: 1;
  createdAt?: string;
  entries: { fingerprint: string; id: string; severity: Severity; stage: Stage }[];
}

/** Violation of one policy rule, with everything a reviewer needs. */
export interface Violation {
  rule: string;
  severity: Severity;
  message: string;
  finding?: Finding;
  detail?: string;
}

export type VerdictStatus = "pass" | "fail" | "error";

export interface Verdict {
  /** 0 pass, 1 policy violated, 2 unauditable/usage/internal. */
  exitCode: 0 | 1 | 2;
  status: VerdictStatus;
  rulesEvaluated: string[];
  violations: Violation[];
  warnings: string[];
  summary: {
    total: number;
    bySeverity: Record<Severity, number>;
    allowed: number;
    expiredAllow: string[];
    newFindings: number;
    stages: { stage: Stage; status: StageStatus; tool: string; reason?: string }[];
    sbom: boolean;
    signed: boolean;
  };
  findings: Finding[];
  startedAt: string;
}

export function emptySeverityCounts(): Record<Severity, number> {
  return { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
}

/** Build the stable fingerprint for a finding. */
export function fingerprintOf(stage: Stage, id: string, resource?: string): string {
  return `${stage}|${id}|${resource ?? "-"}`;
}
