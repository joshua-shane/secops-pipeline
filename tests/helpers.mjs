/**
 * Shared helpers for the test suite. Fully offline: the CLI is exercised
 * against the recorded fixtures under examples/, never the network, never
 * Docker, never git.
 */
import { spawnSync } from "node:child_process";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { fileURLToPath } from "node:url";

export const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
export const CLI = path.join(ROOT, "dist", "cli.js");

/** Run the built CLI. Returns { status, stdout, stderr }. */
export function runCli(args, opts = {}) {
  const r = spawnSync(process.execPath, [CLI, ...args, "--no-color"], {
    encoding: "utf8",
    cwd: opts.cwd ?? ROOT,
    timeout: 120000,
    env: opts.env ?? process.env,
  });
  if (r.error) throw r.error;
  return { status: r.status, stdout: r.stdout ?? "", stderr: r.stderr ?? "" };
}

/** Run without the automatic --no-color (to test color behaviour). */
export function runCliRaw(args, opts = {}) {
  const r = spawnSync(process.execPath, [CLI, ...args], {
    encoding: "utf8",
    cwd: opts.cwd ?? ROOT,
    timeout: 120000,
    env: opts.env ?? process.env,
  });
  if (r.error) throw r.error;
  return { status: r.status, stdout: r.stdout ?? "", stderr: r.stderr ?? "" };
}

export function repoPath(...parts) {
  return path.join(ROOT, ...parts);
}

/** Fresh temp dir under the OS tmp root; caller passes to makeTmp cleanup. */
export function makeTmp(prefix = "secops-test-") {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  return {
    dir,
    file(name, content) {
      const p = path.join(dir, name);
      fs.mkdirSync(path.dirname(p), { recursive: true });
      fs.writeFileSync(p, typeof content === "string" ? content : JSON.stringify(content, null, 2) + "\n", "utf8");
      return p;
    },
    rm() {
      fs.rmSync(dir, { recursive: true, force: true, maxRetries: 3 });
    },
  };
}

export function copyDemoRepo(dest) {
  fs.cpSync(repoPath("examples", "demo-repo"), dest, { recursive: true });
  return dest;
}

export const FIXTURES = {
  cleanSecretsSarif: "examples/reports/secrets.gitleaks.clean.sarif.json",
  hitSecretsSarif: "examples/reports/secrets.gitleaks.hit.sarif.json",
  cleanSastSarif: "examples/reports/sast.semgrep.clean.sarif.json",
  hotspotSastSarif: "examples/reports/sast.semgrep.sarif.json",
  npmAuditVulns: "examples/reports/deps.npm-audit.vulns.json",
  normalisedDeps: "examples/reports/deps.npm-audit.secops.json",
  sbomCdx: "examples/reports/sbom.cdx.json",
  trivyContainer: "examples/reports/container.trivy.json",
  trivyIac: "examples/reports/iac.trivy.json",
  grype: "examples/reports/container.grype.json",
  attestation: "examples/reports/attestation.provenance.json",
  notrunDir: "examples/reports-notrun",
  passPolicy: "examples/policies/pass.policy.json",
  strictPolicy: "examples/policies/strict.policy.json",
  expiredPolicy: "examples/policies/expired-allow.policy.json",
  deltaPolicy: "examples/policies/delta.policy.json",
  inheritedBaseline: "examples/baselines/inherited.baseline.json",
  completeBaseline: "examples/baselines/complete.baseline.json",
};

/** The exact file set `check` must see for the "policy satisfied" scenario. */
export const PASS_FILES = [
  FIXTURES.cleanSecretsSarif,
  FIXTURES.normalisedDeps,
  FIXTURES.cleanSastSarif,
  FIXTURES.attestation,
];

export const STRICT_FILES = [
  FIXTURES.hotspotSastSarif,
  FIXTURES.hitSecretsSarif,
  FIXTURES.trivyContainer,
  FIXTURES.sbomCdx,
];
