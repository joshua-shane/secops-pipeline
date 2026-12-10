/**
 * Report readers parse the recorded fixtures into the normalised format.
 * Asserts exact finding counts and severity mixes — a reader that silently
 * drops findings fakes a greener result than the data supports.
 */
import test from "node:test";
import assert from "node:assert/strict";
import * as fs from "node:fs";
import * as path from "node:path";
import { ROOT, FIXTURES, repoPath, makeTmp } from "./helpers.mjs";
import {
  parseSarif, parseCyclonedx, parseTrivy, parseGrype, parseNpmAudit,
  parseNormalised, detectFormat, loadReportFile, ReportError,
} from "../dist/readers.js";

const doc = (rel) => JSON.parse(fs.readFileSync(repoPath(rel), "utf8"));
const bySeverity = (r) => r.findings.reduce((m, f) => ({ ...m, [f.severity]: m[f.severity] + 1 }), { critical: 0, high: 0, medium: 0, low: 0, info: 0 });

test("SARIF reader: hotspot fixture -> 4 findings, severities 1/0/1/1/1, stages sast", () => {
  const r = parseSarif(doc(FIXTURES.hotspotSastSarif), "sast.semgrep.sarif.json");
  assert.equal(r.format, "sarif");
  assert.equal(r.tool, "semgrep");
  assert.equal(r.findings.length, 4);
  assert.deepEqual(bySeverity(r), { critical: 1, high: 0, medium: 1, low: 1, info: 1 });
  assert.equal(r.findings[0].severity, "critical", "security-severity 9.8 outranks level=error");
  assert.equal(r.findings[0].stage, "sast");
  assert.equal(r.findings[0].id, "python.lang.security.audit.subprocess-shell-true.subprocess-shell-true");
  assert.equal(r.findings[0].resource, "src/report.py:42");
  assert.ok(r.findings.every((f) => f.fingerprint.startsWith("sast|")));
});

test("SARIF reader: clean fixture keeps note/none levels as low/info and never drops anything", () => {
  const r = parseSarif(doc(FIXTURES.cleanSastSarif), "sast.semgrep.clean.sarif.json");
  assert.equal(r.findings.length, 2);
  assert.deepEqual(bySeverity(r), { critical: 0, high: 0, medium: 0, low: 1, info: 1 });
});

test("SARIF reader: empty results is still an ok report (0 findings, status ok)", () => {
  const r = parseSarif(doc(FIXTURES.cleanSecretsSarif), "secrets.gitleaks.clean.sarif.json", { defaultStage: "secrets" });
  assert.equal(r.findings.length, 0);
  assert.equal(r.status, "ok");
  assert.equal(r.stage, "secrets", "defaultStage applies when no findings vote on a stage");
});

test("SARIF reader: gitleaks hit is attributed to the secrets stage", () => {
  const r = parseSarif(doc(FIXTURES.hitSecretsSarif), "secrets.gitleaks.hit.sarif.json", { defaultStage: "secrets" });
  assert.equal(r.findings.length, 1);
  assert.equal(r.findings[0].severity, "high");
  assert.equal(r.findings[0].stage, "secrets");
});

test("CycloneDX reader: 2 vulnerabilities, correct severities and transitivity", () => {
  const r = parseCyclonedx(doc(FIXTURES.sbomCdx), "sbom.cdx.json");
  assert.equal(r.format, "cyclonedx");
  assert.equal(r.findings.length, 2);
  assert.deepEqual(bySeverity(r), { critical: 0, high: 1, medium: 1, low: 0, info: 0 });
  const express = r.findings.find((f) => f.resource === "express");
  assert.equal(express.transitive, false, "secops:transitive=false property wins");
  assert.equal(express.fixAvailable, true, "'fixed in release 4.19.2' parsed from detail");
  const leftPad = r.findings.find((f) => f.resource === "left-pad");
  assert.equal(leftPad.transitive, true, "not in root dependsOn => transitive");
  assert.match(r.notes[0], /3 components inventoried/);
});

test("trivy reader: container image fixture -> 4 findings with severity map and fix info", () => {
  const r = parseTrivy(doc(FIXTURES.trivyContainer), "container.trivy.json");
  assert.equal(r.format, "trivy");
  assert.equal(r.stage, "container");
  assert.equal(r.findings.length, 4);
  assert.deepEqual(bySeverity(r), { critical: 1, high: 1, medium: 0, low: 1, info: 1 });
  const cve = r.findings.find((f) => f.id === "CVE-2024-1234");
  assert.equal(cve.severity, "critical");
  assert.equal(cve.fixAvailable, true);
  assert.equal(cve.fixedIn, "3.0.8-1ubuntu0.4");
  assert.equal(cve.installed, "3.0.2-1build1");
  const unknown = r.findings.find((f) => f.id === "CVE-2022-7777");
  assert.equal(unknown.severity, "info", "UNKNOWN severity maps to info, kept not dropped");
});

test("trivy reader: misconfig fixture lands in the iac stage", () => {
  const r = parseTrivy(doc(FIXTURES.trivyIac), "iac.trivy.json");
  assert.equal(r.findings.length, 3);
  assert.ok(r.findings.every((f) => f.stage === "iac"));
  assert.deepEqual(bySeverity(r), { critical: 0, high: 1, medium: 1, low: 1, info: 0 });
});

test("grype reader: 3 matches -> severities and java transitivity", () => {
  const r = parseGrype(doc(FIXTURES.grype), "container.grype.json");
  assert.equal(r.format, "grype");
  assert.equal(r.stage, "container", "source.type image");
  assert.equal(r.findings.length, 3);
  assert.deepEqual(bySeverity(r), { critical: 1, high: 1, medium: 1, low: 0, info: 0 });
  const jar = r.findings.find((f) => f.id === "CVE-2022-42003");
  assert.equal(jar.transitive, true, "java-archive assumed transitive");
  assert.equal(jar.fixAvailable, true);
  assert.equal(jar.fixedIn, "2.13.4.2");
});

test("npm audit reader: v7 format -> 3 deduped findings, correct direct/transitive split", () => {
  const r = parseNpmAudit(doc(FIXTURES.npmAuditVulns), "deps.npm-audit.vulns.json");
  assert.equal(r.format, "npm-audit");
  assert.equal(r.findings.length, 3);
  assert.deepEqual(bySeverity(r), { critical: 1, high: 1, medium: 0, low: 1, info: 0 });
  assert.equal(r.findings.find((f) => f.resource === "lodash").transitive, false);
  assert.equal(r.findings.find((f) => f.resource === "minimist").transitive, true);
  assert.equal(r.findings.find((f) => f.id === "GHSA-35jh-r3h4-6j62").stage, "deps");
});

test("npm audit reader: empty vulnerabilities map is a ReportError, not a crash (dead ?? regression)", () => {
  // Historical bug: `"via" in Object.values(vulns)[0] ?? {}` threw a raw
  // TypeError on {} because the ?? fallback was unreachable.
  assert.throws(() => parseNpmAudit({ vulnerabilities: {} }, "empty.json"), ReportError);
  // v6 advisories-only documents are explicitly unsupported (not a silent zero-findings pass):
  assert.throws(
    () => parseNpmAudit({ advisories: [{ module_name: "merge", severity: "high" }] }, "legacy.json"),
    ReportError,
    "must reject, never green",
  );
});

test("normalised reader: round-trips a report written by run", () => {
  const ok = parseNormalised(doc(FIXTURES.normalisedDeps), "deps.npm-audit.secops.json");
  assert.equal(ok.status, "ok");
  assert.equal(ok.stage, "deps");
  assert.equal(ok.scanned, 42);
  assert.equal(ok.findings.length, 0);
  const notrun = parseNormalised(doc("examples/reports-notrun/secrets.none.secops.json"), "secrets.none.secops.json");
  assert.equal(notrun.status, "not-run");
  assert.match(notrun.reason, /found on PATH/);
});

test("detectFormat routes every fixture to the right reader", () => {
  assert.equal(detectFormat(doc(FIXTURES.hotspotSastSarif)), "sarif");
  assert.equal(detectFormat(doc(FIXTURES.sbomCdx)), "cyclonedx");
  assert.equal(detectFormat(doc(FIXTURES.trivyContainer)), "trivy");
  assert.equal(detectFormat(doc(FIXTURES.grype)), "grype");
  assert.equal(detectFormat(doc(FIXTURES.npmAuditVulns)), "npm-audit");
  assert.equal(detectFormat(doc(FIXTURES.normalisedDeps)), "secops-normalised");
  assert.equal(detectFormat({ hello: "world" }), null);
});

test("loadReportFile: garbage JSON and unknown shapes raise ReportError with guidance", async () => {
  const tmp = makeTmp();
  try {
    const bad = tmp.file("bad.json", "}{ not json");
    await assert.rejects(() => loadReportFile(bad), ReportError);
    const weird = tmp.file("weird.json", { nope: true });
    await assert.rejects(() => loadReportFile(weird), /unrecognised report shape/);
  } finally {
    tmp.rm();
  }
});

test("every fixture loads through the public path end-to-end", async () => {
  for (const f of [
    FIXTURES.cleanSecretsSarif, FIXTURES.hitSecretsSarif, FIXTURES.cleanSastSarif,
    FIXTURES.hotspotSastSarif, FIXTURES.npmAuditVulns, FIXTURES.normalisedDeps,
    FIXTURES.sbomCdx, FIXTURES.trivyContainer, FIXTURES.trivyIac, FIXTURES.grype,
  ]) {
    const r = await loadReportFile(path.join(ROOT, f));
    assert.ok(["ok", "not-run", "failed"].includes(r.status));
    assert.ok(r.findings.every((x) => x.fingerprint && x.severity && x.stage && x.tool));
  }
});
