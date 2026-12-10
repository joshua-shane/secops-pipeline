/**
 * The policy evaluator — the product.
 *
 * Consumes normalised reports + optional baseline + artifact evidence, walks
 * every rule in policy.json, and produces a Verdict with exit code:
 *   0 = policy satisfied
 *   1 = policy violated
 *   2 = unauditable (required stage could not be evaluated, unreadable
 *       baseline, malformed input). An unauditable result MUST NOT exit 0.
 */
import { readFile } from "node:fs/promises";
import * as path from "node:path";
import {
  SEVERITY_ORDER,
  emptySeverityCounts,
  fingerprintOf,
  type Finding,
  type FingerprintSet,
  type LoadedReport,
  type Severity,
  type Stage,
  type Violation,
  type Verdict,
} from "./types.js";
import type { PolicyDocument, PolicyRule } from "./policy.js";

export interface BaselineData {
  file: string;
  set: FingerprintSet;
}

export async function loadBaseline(file: string): Promise<BaselineData> {
  const raw = await readFile(file, "utf8");
  const doc = JSON.parse(raw) as FingerprintSet;
  if (doc.version !== 1 || !Array.isArray(doc.entries)) {
    throw new Error(`${file}: baseline must be {version:1, entries:[...]}`);
  }
  return { file, set: doc };
}

export function buildBaseline(reports: LoadedReport[]): FingerprintSet {
  const entries = [];
  const seen = new Set<string>();
  for (const r of reports) {
    for (const f of r.findings) {
      if (seen.has(f.fingerprint)) continue;
      seen.add(f.fingerprint);
      entries.push({ fingerprint: f.fingerprint, id: f.id, severity: f.severity, stage: f.stage });
    }
  }
  entries.sort((a, b) => a.fingerprint.localeCompare(b.fingerprint));
  return { version: 1, createdAt: new Date().toISOString(), entries };
}

export interface EvalOptions {
  /** Override policy fail-on-severity rule threshold(s) with a CLI flag. */
  failOn?: Severity;
  baseline?: BaselineData | null;
  /** Baseline file named by the policy rule itself (block-new-findings). */
  baselineFromRule?: string;
  /** SBOM + attestation evidence discovered on disk (gate) or CLI flags. */
  artifacts?: ArtifactEvidence;
  /** Evaluation clock, injectable for deterministic tests. */
  now?: Date;
  /**
   * Explicit operator override for --allow-missing: NOT-RUN/failed stages
   * become logged warnings instead of unauditable failures. Never default.
   */
  allowMissing?: boolean;
}

export interface ArtifactEvidence {
  sbomFiles: string[];      // parseable CycloneDX/SPDX documents
  sbomFormat: ("cyclonedx" | "spdx")[];
  attestations: { file: string; signer?: string; hasSignature: boolean }[];
  /** scanned-resource counts declared per stage by normalised reports. */
  scannedCounts: Partial<Record<Stage, number>>;
}

export function emptyArtifacts(): ArtifactEvidence {
  return { sbomFiles: [], sbomFormat: [], attestations: [], scannedCounts: {} };
}

interface AllowEntry {
  id: string;
  reason: string;
  expires: Date;
  stage?: Stage;
  expired: boolean;
}

function matchAllow(entry: { id: string; stage?: Stage }, f: Finding): boolean {
  if (entry.stage && entry.stage !== f.stage) return false;
  if (entry.id.endsWith("*")) return f.id.startsWith(entry.id.slice(0, -1));
  return f.id === entry.id || f.fingerprint === entry.id;
}

/** Evaluate a policy against loaded reports. Pure: everything is data in. */
export function evaluatePolicy(policy: PolicyDocument, reports: LoadedReport[], opts: EvalOptions = {}): Verdict {
  const now = opts.now ?? new Date();
  const violations: Violation[] = [];
  const warnings: string[] = [];
  const rulesEvaluated: string[] = [];
  const all = reports.flatMap((r) => r.findings);
  const seen = new Set<string>();
  const findings: Finding[] = [];
  for (const f of all) {
    if (!seen.has(f.fingerprint)) {
      seen.add(f.fingerprint);
      findings.push(f);
    }
  }

  // --- allow entries (also used as suppression by other rules) ---
  const allowEntries: AllowEntry[] = [];
  for (const rule of policy.rules) {
    if (rule.type !== "allow") continue;
    const expires = new Date(String(rule.expires));
    allowEntries.push({
      id: String(rule.id),
      reason: String(rule.reason),
      expires,
      stage: rule.stage as Stage | undefined,
      expired: Number.isNaN(expires.getTime()) ? true : expires.getTime() < now.getTime(),
    });
  }

  const allowedIds = new Set<string>();
  for (const f of findings) {
    const entry = allowEntries.find((a) => !a.expired && matchAllow(a, f));
    if (entry) allowedIds.add(f.fingerprint);
  }
  const expired = allowEntries.filter((e) => e.expired);
  const active = allowEntries.filter((e) => !e.expired);

  // Stage status per stage: a stage is ok if any report claims it with ok.
  const stageStatus = new Map<Stage, { status: LoadedReport["status"]; tool: string; reason?: string }>();
  for (const r of reports) {
    const prev = stageStatus.get(r.stage);
    if (!prev || (prev.status !== "ok" && r.status === "ok")) {
      stageStatus.set(r.stage, { status: r.status, tool: r.tool, reason: r.reason });
    }
  }

  const effective = findings.filter((f) => !allowedIds.has(f.fingerprint));
  let exitCode: 0 | 1 | 2 = 0;
  const fail = (v: Violation, hard = false) => {
    violations.push(v);
    if (hard) exitCode = 2;
    else if (exitCode === 0) exitCode = 1;
  };

  for (const rule of policy.rules) {
    rulesEvaluated.push(rule.type);
    switch (rule.type) {
      case "fail-on-severity": {
        let threshold = (rule.severity ?? opts.failOn ?? "high") as Severity;
        if (opts.failOn) threshold = opts.failOn; // CLI flag overrides policy
        for (const f of effective) {
          if (SEVERITY_ORDER[f.severity] >= SEVERITY_ORDER[threshold]) {
            fail({
              rule: rule.type,
              severity: f.severity,
              finding: f,
              message: `${f.severity.toUpperCase()} ${f.stage}/${f.id} at ${f.resource ?? f.location ?? "n/a"} >= threshold "${threshold}"`,
              detail: f.title,
            });
          }
        }
        break;
      }
      case "allow": {
        for (const e of expired) {
          fail({
            rule: "allow-expired",
            severity: "high",
            message: `allow entry "${e.id}" expired ${e.expires.toISOString().slice(0, 10)} — original reason: "${e.reason}"`,
            detail: "Expired exceptions are findings, not silence. Renew (new expiry + still-true reason) or fix.",
          });
        }
        break;
      }
      case "require-stages": {
        for (const stage of rule.stages as Stage[]) {
          const st = stageStatus.get(stage);
          if (!st || st.status !== "ok") {
            const status = st?.status ?? "not-run";
            const message = `required stage "${stage}" was ${status}${st?.reason ? ` (${st.reason})` : " — no report supplied"}`;
            if (opts.allowMissing) {
              warnings.push(`--allow-missing override: ${message} (logged, not enforced)`);
            } else {
              fail(
                {
                  rule: rule.type,
                  severity: "high",
                  message,
                  detail: "Fail-closed: a stage that did not run is not a stage that passed. Install the tool or pass --allow-missing explicitly.",
                },
                true, // unauditable -> exit 2, not a plain policy fail
              );
            }
          }
        }
        break;
      }
      case "require-sbom": {
        const want = (rule.format ?? "any") as string;
        const have = opts.artifacts?.sbomFormat ?? [];
        const ok = want === "any" ? have.length > 0 : have.includes(want as "cyclonedx" | "spdx");
        if (!ok) {
          fail({
            rule: rule.type,
            severity: "high",
            message: `no parseable ${want === "any" ? "SBOM" : want.toUpperCase() + " SBOM"} artifact found`,
            detail: "The gate verifies the SBOM parses and is present — it does NOT verify its provenance cryptographically.",
          });
        }
        break;
      }
      case "require-signed": {
        const atts = opts.artifacts?.attestations ?? [];
        let ok = atts.some((a) => a.hasSignature);
        if (ok && rule.signer) ok = atts.some((a) => a.hasSignature && a.signer === rule.signer);
        if (!ok) {
          fail({
            rule: rule.type,
            severity: "high",
            message: rule.signer
              ? `no signed attestation with signer "${rule.signer}" found`
              : "no signed attestation (sigstore provenance or signature field) found",
            detail: "Signature PRESENCE is checked; verification of the cryptography is cosign's job, not the gate's.",
          });
        }
        break;
      }
      case "max-findings": {
        const sev = (rule.severity as Severity) ?? "high";
        const max = Number(rule.max ?? 0);
        const stage = rule.stage as Stage | undefined;
        const count = effective.filter((f) => f.severity === sev && (!stage || f.stage === stage)).length;
        if (count > max) {
          fail({
            rule: rule.type,
            severity: sev,
            message: `${count} ${sev} findings${stage ? ` in stage ${stage}` : ""} exceed cap ${max}`,
          });
        }
        break;
      }
      case "max-transitive-findings": {
        const sev = (rule.severity as Severity) ?? "high";
        const max = Number(rule.max ?? 0);
        const transitive = effective.filter((f) => f.transitive === true && SEVERITY_ORDER[f.severity] >= SEVERITY_ORDER[sev]);
        if (transitive.length > max) {
          fail({
            rule: rule.type,
            severity: sev,
            message: `${transitive.length} transitive findings at/above ${sev} exceed cap ${max}`,
            detail: transitive.slice(0, 5).map((f) => f.id).join(", ") + (transitive.length > 5 ? ", …" : ""),
          });
        }
        break;
      }
      case "block-new-findings": {
        const sev = (rule.severity as Severity) ?? "high";
        const maxNew = Number(rule.maxNew ?? 0);
        const baseline = opts.baseline ?? undefined;
        if (!baseline) {
          fail(
            {
              rule: rule.type,
              severity: "high",
              message: "block-new-findings rule present but no baseline available — delta is unmeasurable",
              detail: "Pass --baseline <file> or generate one: secops-pipeline gate --write-baseline baseline.json. Fail-closed: no baseline, no pass.",
            },
            true, // unauditable
          );
        } else {
          const known = new Set(baseline.set.entries.map((e) => e.fingerprint));
          const fresh = effective.filter((f) => SEVERITY_ORDER[f.severity] >= SEVERITY_ORDER[sev] && !known.has(f.fingerprint));
          if (fresh.length > maxNew) {
            for (const f of fresh.slice(0, 25)) {
              fail({
                rule: rule.type,
                severity: f.severity,
                finding: f,
                message: `NEW ${f.severity.toUpperCase()} ${f.stage}/${f.id} not in baseline ${path.basename(baseline.file)}`,
                detail: `${f.resource ?? f.location ?? ""} (inherited findings would not appear here)`.trim(),
              });
            }
            if (fresh.length > 25) {
              fail({ rule: rule.type, severity: sev, message: `… and ${fresh.length - 25} more new findings` });
            }
          }
        }
        break;
      }
      case "min-scanned": {
        const stage = rule.stage as Stage;
        const min = Number(rule.min ?? 0);
        const have = opts.artifacts?.scannedCounts?.[stage];
        if (have === undefined) {
          fail({
            rule: rule.type,
            severity: "medium",
            message: `stage "${stage}" report does not state how many resources it scanned`,
            detail: "A scanner that cannot say what it looked at is not auditable. Re-run with `secops-pipeline run " + stage + "`.",
          });
        } else if (have < min) {
          fail({
            rule: rule.type,
            severity: "medium",
            message: `stage "${stage}" scanned ${have} resources, below required ${min}`,
            detail: "Usually a misconfigured scan path — the tool found nothing to look at.",
          });
        }
        break;
      }
      default: {
        fail({
          rule: "unknown-rule",
          severity: "high",
          message: `unknown rule type "${(rule as PolicyRule).type}" passed schema validation — internal error`,
        }, true);
      }
    }
  }

  // Severity override with no explicit rule still applies the flag even if
  // the policy lacks fail-on-severity, so --fail-on works on any policy.
  if (opts.failOn && !policy.rules.some((r) => r.type === "fail-on-severity")) {
    rulesEvaluated.push("fail-on-severity (from --fail-on)");
    for (const f of effective) {
      if (SEVERITY_ORDER[f.severity] >= SEVERITY_ORDER[opts.failOn]) {
        fail({
          rule: "fail-on-severity",
          severity: f.severity,
          finding: f,
          message: `--fail-on ${opts.failOn}: ${f.severity.toUpperCase()} ${f.stage}/${f.id}`,
        });
      }
    }
  }

  const bySeverity = emptySeverityCounts();
  for (const f of effective) bySeverity[f.severity]++;

  return {
    exitCode,
    status: exitCode === 0 ? "pass" : exitCode === 1 ? "fail" : "error",
    rulesEvaluated,
    violations,
    warnings: [
      ...warnings,
      ...(active.length ? [`${active.length} allow entr${active.length === 1 ? "y" : "ies"} suppressing findings (each expires)`] : []),
      ...reports.filter((r) => r.status !== "ok").map((r) => `stage ${r.stage}: ${r.status}${r.reason ? " — " + r.reason : ""}`),
    ],
    summary: {
      total: findings.length,
      bySeverity,
      allowed: allowedIds.size,
      expiredAllow: expired.map((e) => e.id),
      newFindings: opts.baseline
        ? effective.filter((f) => !new Set(opts.baseline!.set.entries.map((e) => e.fingerprint)).has(f.fingerprint)).length
        : 0,
      stages: [...stageStatus.entries()].map(([stage, v]) => ({ stage, ...v })),
      sbom: (opts.artifacts?.sbomFormat.length ?? 0) > 0,
      signed: (opts.artifacts?.attestations ?? []).some((a) => a.hasSignature),
    },
    findings,
    startedAt: now.toISOString(),
  };
}

/** Deterministic fingerprint helper re-exported for baselines of raw inputs. */
export { fingerprintOf };
