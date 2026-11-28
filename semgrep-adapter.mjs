import { spawn } from "node:child_process";
import { promises as fs } from "node:fs";
import os from "node:os";
import path from "node:path";
import { normalizeFinding } from "./normalized-finding.mjs";

const DEFAULT_TIMEOUT_MS = 30_000;
const DEFAULT_OUTPUT_BYTES = 2 * 1024 * 1024;
const DEFAULT_CONFIG = "p/security-audit";

function safeRelative(root, candidate) {
  const absoluteRoot = path.resolve(root);
  const absoluteCandidate = path.resolve(root, candidate);
  const relative = path.relative(absoluteRoot, absoluteCandidate);
  return relative && !relative.startsWith("..") && !path.isAbsolute(relative) ? relative : "";
}

export function normalizeSemgrepResults(payload, snapshotRoot, options = {}) {
  const findings = [];
  for (const result of Array.isArray(payload?.results) ? payload.results : []) {
    const relative = safeRelative(snapshotRoot, result.path);
    const startLine = Number(result.start?.line);
    const endLine = Number(result.end?.line || startLine);
    if (!relative || !Number.isInteger(startLine) || startLine < 1 || !Number.isInteger(endLine) || endLine < startLine) continue;
    const ruleId = String(result.check_id || "semgrep/unknown").slice(0, 160);
    findings.push(normalizeFinding({
      rule_id: ruleId,
      category: String(result.extra?.metadata?.category || "semgrep").slice(0, 100),
      severity: String(result.extra?.severity || "medium").toLowerCase(),
      source_location: { path: relative, line: startLine, column: Number(result.start?.col) || 1 },
      sink_location: { path: relative, line: endLine, column: Number(result.end?.col) || 1 },
      trace: [{ kind: "observed", path: relative, line: startLine, label: "Semgrep match" }],
      evidence: [{ kind: "semgrep", path: relative, line: startLine, message: String(result.extra?.message || "Semgrep rule matched.").slice(0, 500) }],
      status: "needs_validation",
      confidence: "semgrep",
      blockers: ["Semgrep output is advisory evidence and requires Kavach validation."],
      engine: "semgrep",
      revision: options.revision || "unknown",
      scan_id: options.scanId || null
    }));
  }
  return findings;
}

export async function runSemgrep(snapshotRoot, options = {}) {
  const timeoutMs = Math.max(1000, Math.min(Number(options.timeoutMs) || DEFAULT_TIMEOUT_MS, 120_000));
  const maxOutputBytes = Math.max(16 * 1024, Math.min(Number(options.maxOutputBytes) || DEFAULT_OUTPUT_BYTES, 8 * 1024 * 1024));
  const config = String(options.config || DEFAULT_CONFIG);
  const home = await fs.mkdtemp(path.join(os.tmpdir(), "kavach-semgrep-home-"));
  const certificateBundle = process.env.SSL_CERT_FILE || (process.platform === "darwin" ? "/etc/ssl/cert.pem" : "");
  try { return await new Promise(resolve => {
    let output = "";
    let errorOutput = "";
    let settled = false;
    const finish = value => { if (!settled) { settled = true; resolve(value); } };
    const executable = String(options.binary || process.env.KAVACH_SEMGREP_BIN || "semgrep");
    const child = spawn(executable, ["--json", "--no-git-ignore", "--metrics", "off", "--config", config, snapshotRoot], {
      cwd: snapshotRoot,
      env: { PATH: process.env.PATH || "/usr/bin:/bin", HOME: home, ...(certificateBundle ? { SSL_CERT_FILE: certificateBundle } : {}), SEMGREP_SEND_METRICS: "off", SEMGREP_ENABLE_VERSION_CHECK: "0" },
      stdio: ["ignore", "pipe", "pipe"]
    });
    const timer = setTimeout(() => { child.kill("SIGKILL"); finish({ state: "timeout", findings: [], error: "Semgrep exceeded its execution time limit." }); }, timeoutMs);
    const append = chunk => {
      output += chunk.toString("utf8");
      if (Buffer.byteLength(output, "utf8") > maxOutputBytes) { child.kill("SIGKILL"); finish({ state: "blocked", findings: [], error: "Semgrep output exceeded the bounded limit." }); }
    };
    child.stdout.on("data", append);
    child.stderr.on("data", chunk => {
      if (Buffer.byteLength(errorOutput, "utf8") < maxOutputBytes) errorOutput += chunk.toString("utf8");
    });
    child.on("error", error => { clearTimeout(timer); finish({ state: error.code === "ENOENT" ? "unavailable" : "error", findings: [], error: error.code === "ENOENT" ? "Semgrep is not installed." : error.message }); });
    child.on("close", code => {
      clearTimeout(timer);
      if (settled) return;
      try {
        const payload = JSON.parse(output);
        finish({
          state: code === 0 || code === 1 ? "complete" : "error",
          findings: normalizeSemgrepResults(payload, snapshotRoot, options),
          error: code > 1 ? `Semgrep exited with code ${code}.` : "",
          diagnostics: errorOutput.slice(0, 2000)
        });
      } catch { finish({ state: "error", findings: [], error: "Semgrep returned malformed JSON.", diagnostics: errorOutput.slice(0, 2000) }); }
    });
  }); } finally { await fs.rm(home, { recursive: true, force: true }).catch(() => {}); }
}
