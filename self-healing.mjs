import { spawn } from "node:child_process";
import crypto from "node:crypto";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.dirname(fileURLToPath(import.meta.url));
const PYTHON = String(process.env.KAVACH_PYTHON || "python3").trim() || "python3";
const ENGINE = path.join(ROOT, "self_healing", "engine.py");
const MAX_OUTPUT = 2 * 1024 * 1024;

export function repairJobId() {
  return crypto.randomUUID();
}

export function runSelfHealingPython(action, payload, { timeoutMs = 20000 } = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(PYTHON, [ENGINE, action], {
      cwd: ROOT,
      env: { PATH: process.env.PATH || "/usr/bin:/bin", PYTHONUNBUFFERED: "1" },
      stdio: ["pipe", "pipe", "pipe"],
      windowsHide: true
    });
    let stdout = "";
    let stderr = "";
    let closed = false;
    const append = (current, chunk) => current.length >= MAX_OUTPUT ? current : current + chunk.toString("utf8").slice(0, MAX_OUTPUT - current.length);
    child.stdout.on("data", chunk => { stdout = append(stdout, chunk); });
    child.stderr.on("data", chunk => { stderr = append(stderr, chunk); });
    const timer = setTimeout(() => child.kill("SIGTERM"), timeoutMs);
    const finish = (error, result = null) => {
      if (closed) return;
      closed = true;
      clearTimeout(timer);
      if (error) reject(error); else resolve(result);
    };
    child.on("error", error => finish(new Error(`Python self-healing engine is unavailable: ${error.message}`)));
    child.on("close", code => {
      if (code !== 0) return finish(new Error(stderr.trim() || `Python self-healing engine exited with code ${code}.`));
      try {
        const result = JSON.parse(stdout);
        if (result && typeof result.error === "string") return finish(new Error(result.error));
        finish(null, result);
      } catch { finish(new Error("Python self-healing engine returned invalid JSON.")); }
    });
    child.stdin.end(JSON.stringify(payload || {}));
  });
}

export function findingForRepair(result, findingId) {
  const wanted = String(findingId || "").trim();
  const cve = (result?.cveFindings || []).find(item => item.id === wanted || item.advisoryId === wanted);
  if (!cve) return null;
  const manifests = [...new Set((result?.dependencies || []).filter(item => item?.ecosystem === "npm" && item?.name === cve.package && item?.version === cve.version).map(item => item.source).concat(cve.manifest).filter(Boolean))];
  return {
    ...cve,
    manifests,
    findingId: cve.id || cve.advisoryId,
    verdict: "confirmed",
    confirmed: true,
    source: result.source || {},
    scanId: result.id || ""
  };
}

export function sourceFindingForRepair(result, findingId) {
  const wanted = String(findingId || "").trim();
  const source = (result?.sourceFindings || []).find(item => item?.id === wanted || item?.fingerprint === wanted);
  if (!source) return null;
  return {
    ...source,
    findingId: source.id || source.fingerprint,
    verdict: source.verdict || "needs_validation",
    confirmed: source.verdict === "confirmed" || source.confirmed === true,
    source: result.source || {},
    scanId: result.id || ""
  };
}


// Findings produced by the Cloudflare six-phase security audit skill (result.audit.findings).
// They are model-derived, so they map to an agent repair only; deterministic handlers never act on them.
export function auditFindingForRepair(result, findingId) {
  const wanted = String(findingId || "").trim();
  if (!wanted) return null;
  const records = Array.isArray(result?.audit?.findings) ? result.audit.findings : [];
  const record = records.find(item => item?.fingerprint === wanted && item.verdict !== "rejected");
  if (!record) return null;
  const trace = Array.isArray(record.trace) ? record.trace : [];
  const evidence = Array.isArray(record.evidence) ? record.evidence : [];
  const sink = trace.find(step => step?.kind === "sink") || trace.at(-1) || evidence[0] || {};
  const files = [...new Set(trace.map(step => step?.file).concat(evidence.map(item => item?.file)).filter(item => typeof item === "string" && item))];
  return {
    id: record.fingerprint,
    fingerprint: record.fingerprint,
    findingId: record.fingerprint,
    origin: "cloudflare-audit",
    title: record.title || "Cloudflare audit finding",
    description: record.description || record.root_cause || record.claimed_root_cause || "",
    root_cause: record.root_cause || record.claimed_root_cause || "",
    remediation: record.remediation || null,
    path: sink.file || files[0] || "",
    line: Number(sink.line) || null,
    files,
    trace,
    evidence,
    verdict: record.verdict,
    confirmed: record.verdict === "confirmed",
    source: result.source || {},
    scanId: result.id || ""
  };
}
