/**
 * Policy document model: loading, schema validation with actionable errors,
 * and the rule catalogue that drives `explain` and generated docs.
 */
import { readFile } from "node:fs/promises";
import * as path from "node:path";
import { fileURLToPath } from "node:url";
import { validateSchema } from "./jsonschema.js";
import { isSeverity, isStage, type Severity, type Stage } from "./types.js";

export type RuleType =
  | "fail-on-severity"
  | "allow"
  | "require-stages"
  | "require-sbom"
  | "require-signed"
  | "max-findings"
  | "max-transitive-findings"
  | "block-new-findings"
  | "min-scanned";

export interface PolicyRule {
  type: RuleType;
  [key: string]: unknown;
}

export interface PolicyDocument {
  version: 1;
  metadata?: { name?: string; owner?: string; notes?: string };
  rules: PolicyRule[];
  /** Absolute path the policy was loaded from, for error messages. */
  source?: string;
}

export class PolicyError extends Error {
  constructor(message: string, readonly hints: string[] = []) {
    super(message);
    this.name = "PolicyError";
  }
}

export interface RuleDoc {
  type: RuleType;
  summary: string;
  why: string;
  failsWhen: string[];
  options: { name: string; required: boolean; note: string }[];
}

/**
 * The single source of truth for rule semantics. `explain`, generated docs and
 * the evaluator all read this — keeping them from drifting apart.
 */
export const RULE_DOCS: RuleDoc[] = [
  {
    type: "fail-on-severity",
    summary: "Fail the gate when any non-allowed finding is at or above a severity threshold.",
    why: "The blunt instrument: no vulnerable dependency or exploitable secret above the bar should merge. Placing the bar per-repo (release tooling: critical; service: high; library: medium) is the normal tuning knob.",
    failsWhen: [
      "A finding exists with severity >= threshold that no unexpired allow entry covers.",
    ],
    options: [
      { name: "severity", required: true, note: "critical|high|medium|low|info — threshold is inclusive." },
    ],
  },
  {
    type: "allow",
    summary: "Suppress a specific finding id with a mandatory reason and EXPIRY.",
    why: "Vulnerability management is deferral, not elimination. An allowlist without an expiry is how 'temporary' exceptions outlive their team. Expired entries stop suppressing AND are reported as violations, so the debt is visible instead of silent.",
    failsWhen: [
      "An entry has expired: findings it used to cover are evaluated normally, and the expired entry itself is a violation.",
      "An entry is missing reason/expires (rejected at load time by the schema).",
    ],
    options: [
      { name: "id", required: true, note: "Finding id to match (CVE id, or stage rule id, or 'prefix*' wildcard)." },
      { name: "reason", required: true, note: "Why this is acceptable — a sentence, not 'TODO'." },
      { name: "expires", required: true, note: "RFC3339 date after which the entry stops applying." },
      { name: "stage", required: false, note: "Narrow the match to one stage." },
    ],
  },
  {
    type: "require-stages",
    summary: "Named stages must have produced an evaluated (ok) report.",
    why: "A green pipeline where the secret scan silently never ran is worse than a red one — it manufactures false confidence. This rule is the mechanical expression of fail-closed: missing output equals missing scan equals violation.",
    failsWhen: [
      "No report for the stage was provided, or the report status is not-run/failed/skipped.",
    ],
    options: [
      { name: "stages", required: true, note: "Array of stage names: secrets|deps|sast|container|iac|policy." },
    ],
  },
  {
    type: "require-sbom",
    summary: "A parseable SBOM (CycloneDX or SPDX) artifact must be present in the reports directory.",
    why: "You cannot respond to a supply-chain incident against a build you cannot inventory. The SBOM is also the input for delta gating after dependency upgrades.",
    failsWhen: [
      "No file parses as a CycloneDX (bomFormat) or SPDX (SPDXID + spdxVersion) document.",
    ],
    options: [
      { name: "format", required: false, note: "'any' (default) | 'cyclonedx' | 'spdx'. Not verified cryptographically — presence + parseability only." },
    ],
  },
  {
    type: "require-signed",
    summary: "A signed provenance/attestation artifact must be present.",
    why: "An SBOM nobody signed is a suggestion. Signature presence is a cheap signal that the artifact travelled through an accountable path; the gate checks that the attestation exists and declares a signature, not the cryptography (cosign/sigstore verify it).",
    failsWhen: [
      "No attestation JSON (predicateType sigstore/provenance or a top-level signature field) is present.",
    ],
    options: [
      { name: "signer", required: false, note: "If set, the attestation's signer field must match exactly." },
    ],
  },
  {
    type: "max-findings",
    summary: "Absolute cap on non-allowed findings at a given severity (optionally per stage).",
    why: "Severity thresholds are binary; sometimes the honest policy is 'some medium findings are tolerated, twenty are a smell'. Caps turn a pile of warnings into a trend you can watch.",
    failsWhen: [
      "Count of non-allowed findings at exactly the named severity exceeds max.",
    ],
    options: [
      { name: "severity", required: true, note: "Severity level counted (exact match, not at-or-above)." },
      { name: "max", required: true, note: "Allowed count; 0 means none tolerated." },
      { name: "stage", required: false, note: "Restrict the count to one stage." },
    ],
  },
  {
    type: "max-transitive-findings",
    summary: "Cap findings whose dependency path is transitive (indirect) at a severity.",
    why: "Transitive vulnerabilities are the ones you cannot fix by editing package.json, so teams let them accumulate forever. A cap keeps the indirect surface bounded even when every individual entry looks ignorable.",
    failsWhen: [
      "Count of non-allowed transitive findings at/above the named severity exceeds max.",
    ],
    options: [
      { name: "severity", required: true, note: "Counted at-or-above this severity." },
      { name: "max", required: true, note: "Allowed transitive count." },
    ],
  },
  {
    type: "block-new-findings",
    summary: "Delta gate: fail when findings NOT in the recorded baseline appear at/above a severity.",
    why: "The pragmatic rule for adopting security on an existing repo. Absolute counts punish inherited debt and encourage threshold-gaming; gating the DELTA means every PR must at least leave the repo no worse. Pair with a baseline refresh PR when you pay down debt.",
    failsWhen: [
      "A baseline file was provided and >= maxNew+1 findings have fingerprints absent from it at/above severity.",
      "The rule is present but no baseline file could be loaded (fail-closed: unmeasurable delta).",
    ],
    options: [
      { name: "severity", required: true, note: "New findings at-or-above this severity count." },
      { name: "maxNew", required: false, note: "Tolerance for new findings; default 0 — block any regression." },
    ],
  },
  {
    type: "min-scanned",
    summary: "A stage must report scanning at least N resources.",
    why: "A scanner pointed at an empty directory 'passes' beautifully. Requiring a minimum number of scanned files/packages/images catches misconfiguration that looks like green.",
    failsWhen: [
      "The stage report's scanned count is below min (or the report does not state a count).",
    ],
    options: [
      { name: "stage", required: true, note: "Stage to inspect." },
      { name: "min", required: true, note: "Minimum resources the tool must have scanned." },
    ],
  },
];

export function ruleDoc(type: RuleType): RuleDoc {
  const doc = RULE_DOCS.find((r) => r.type === type);
  if (!doc) throw new Error(`missing rule docs for ${type}`);
  return doc;
}

export function defaultStarterPolicy(): PolicyDocument {
  return {
    version: 1,
    metadata: { name: "starter-policy", owner: "secops", notes: "Fail-closed starter. Tune `severity` bars per repo; delete this notes field when you do." },
    rules: [
      { type: "fail-on-severity", severity: "high" },
      { type: "require-stages", stages: ["secrets", "deps", "sast"] },
      { type: "max-transitive-findings", severity: "high", max: 10 },
      { type: "block-new-findings", severity: "high", maxNew: 0 },
    ],
  };
}

/** Locate the shipped schema relative to dist/ or repo root. */
export async function loadSchema(): Promise<Record<string, unknown>> {
  const here = path.dirname(fileURLToPath(import.meta.url));
  const candidates = [
    path.resolve(here, "..", "schema", "policy.schema.json"),
    path.resolve(here, "schema", "policy.schema.json"),
  ];
  for (const p of candidates) {
    try {
      return JSON.parse(await readFile(p, "utf8")) as Record<string, unknown>;
    } catch {
      /* try next */
    }
  }
  throw new PolicyError("policy.schema.json not found next to the installed package", [
    "The published package must ship the schema/ directory (package.json files field).",
  ]);
}

let schemaCache: Record<string, unknown> | null = null;

/** Schema-backed validation (async because the schema is read once from disk). */
export async function loadPolicy(file: string): Promise<PolicyDocument> {
  let raw: string;
  try {
    raw = await readFile(file, "utf8");
  } catch (err) {
    throw new PolicyError(`cannot read policy file ${file}: ${(err as Error).message}`, [
      "Run `secops-pipeline init` to write a starter policy.json.",
    ]);
  }
  let doc: unknown;
  try {
    doc = JSON.parse(stripBom(raw));
  } catch (err) {
    throw new PolicyError(`${file}: invalid JSON — ${(err as Error).message}`);
  }
  schemaCache ??= await loadSchema();
  const issues = validateSchema(schemaCache, doc);
  // Additional semantic checks the schema cannot express.
  const semantic = semanticChecks(doc);
  if (issues.length || semantic.length) {
    const lines = [...issues, ...semantic].map((i) => `  - ${i.path}: ${i.message}`).join("\n");
    throw new PolicyError(`${file} does not satisfy policy.schema.json:\n${lines}`, [
      "Validate rule shapes against schema/policy.schema.json.",
      "Run `secops-pipeline explain <rule-type>` for what each rule means.",
    ]);
  }
  const policy = doc as PolicyDocument;
  policy.source = path.resolve(file);
  return policy;
}

/** Synchronous validation used after programmatic construction (init output). */
export function checkPolicyObject(doc: unknown): { ok: boolean; errors: string[] } {
  if (!schemaCache) return { ok: false, errors: ["schema not loaded yet"] };
  const issues = validateSchema(schemaCache, doc).concat(semanticChecks(doc));
  return { ok: issues.length === 0, errors: issues.map((i) => `${i.path}: ${i.message}`) };
}

export async function ensureSchemaLoaded(): Promise<void> {
  schemaCache ??= await loadSchema();
}

function stripBom(s: string): string {
  return s.charCodeAt(0) === 0xfeff ? s.slice(1) : s;
}

/**
 * Cross-field constraints the JSON schema subset cannot express directly:
 * the oneOf branch is selected by `type`, so a malformed property set for a
 * known type must be attributed to that branch.
 */
function semanticChecks(doc: unknown): { path: string; message: string }[] {
  const out: { path: string; message: string }[] = [];
  const d = doc as { rules?: unknown[] };
  if (!Array.isArray(d?.rules)) return out;
  d.rules.forEach((r, i) => {
    const rule = r as PolicyRule;
    if (!rule || typeof rule !== "object" || typeof rule.type !== "string") return; // schema reports it
    if (rule.type === "allow") {
      if (typeof rule.expires === "string" && Number.isNaN(Date.parse(rule.expires))) {
        out.push({ path: `rules[${i}].expires`, message: `"${rule.expires}" is not a parseable date` });
      }
    }
    if ("severity" in rule && typeof rule.severity === "string" && !isSeverity(rule.severity)) {
      out.push({ path: `rules[${i}].severity`, message: `unknown severity "${rule.severity}"` });
    }
    if ("stage" in rule && typeof rule.stage === "string" && !isStage(rule.stage)) {
      out.push({ path: `rules[${i}].stage`, message: `unknown stage "${rule.stage}"` });
    }
  });
  return out;
}
