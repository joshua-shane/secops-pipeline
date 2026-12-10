/**
 * Library entry point. The CLI (cli.ts) is the primary surface; this barrel
 * exposes the building blocks for programmatic use (e.g. pre-commit tooling).
 */
export * from "./types.js";
export { evaluatePolicy, loadBaseline, buildBaseline } from "./engine.js";
export type { EvalOptions, ArtifactEvidence, BaselineData } from "./engine.js";
export { loadPolicy, PolicyError, RULE_DOCS, defaultStarterPolicy } from "./policy.js";
export type { PolicyDocument, PolicyRule, RuleDoc, RuleType } from "./policy.js";
export {
  loadReportFile, detectFormat, parseSarif, parseCyclonedx,
  parseTrivy, parseGrype, parseNpmAudit, parseNormalised, ReportError,
} from "./readers.js";
export { renderTable, renderMarkdown, verdictToJson, Palette } from "./render.js";
export { runStage, STAGE_TOOLS } from "./stages.js";
export type { StageRunResult, ToolSpec } from "./stages.js";
export { initRepo } from "./init.js";
export { lintWorkflowText, lintWorkflowFile, runActionlint } from "./workflowlint.js";
export { parseYamlSubset, mapGet, mapHas, isYamlMap, isYamlSeq, YamlParseError } from "./yaml.js";
export { validateSchema } from "./jsonschema.js";
