import crypto from "node:crypto";
import { applyUnifiedDiff, diffFromEdits } from "./agent-patch.mjs";

const MAX_FILES = 24;
const MAX_FILE_BYTES = 512 * 1024;
const MAX_TOTAL_BYTES = 4 * 1024 * 1024;
const MAX_RESPONSE_BYTES = 64 * 1024;
const CLOUD_PROVIDERS = new Set(["codex", "gemini-cli"]);
const PROVIDERS = new Set(["ollama", "mlx", "apple-fm", "codex", "gemini-cli"]);
const ACTIONS = new Set(["analyze", "propose-fix"]);

function text(value, max = 500) {
  return typeof value === "string" ? value.trim().slice(0, max) : "";
}

function safePath(value) {
  const normalized = text(value, 500).replaceAll("\\", "/");
  if (!normalized || normalized.startsWith("/") || normalized.split("/").some(part => !part || part === "." || part === "..")) return null;
  return normalized;
}

function hash(content) {
  return crypto.createHash("sha256").update(content).digest("hex");
}

export function validateAdkInput(input) {
  const provider = text(input?.provider, 80);
  const model = text(input?.model, 160);
  const action = text(input?.action, 40);
  const findingId = text(input?.findingId, 240);
  const revision = text(input?.revision, 240);
  const files = Array.isArray(input?.files) ? input.files : [];
  const errors = [];
  if (!PROVIDERS.has(provider)) errors.push("The selected provider is not supported.");
  if (!model) errors.push("A model must be selected; Kavach will not silently choose one.");
  if (!ACTIONS.has(action)) errors.push("The requested ADK action is not supported.");
  if (!findingId) errors.push("A validated finding ID is required.");
  if (!revision) errors.push("The scanned revision is required for stale-patch protection.");
  if (CLOUD_PROVIDERS.has(provider) && input?.cloudConsent !== true) errors.push("Explicit cloud-processing consent is required for this provider.");
  if (!files.length || files.length > MAX_FILES) errors.push(`The evidence snapshot must contain between 1 and ${MAX_FILES} files.`);
  let total = 0;
  const seen = new Set();
  const normalizedFiles = [];
  for (const file of files) {
    const path = safePath(file?.path);
    const content = typeof file?.content === "string" ? file.content : null;
    if (!path || content == null || seen.has(path)) { errors.push("The evidence snapshot contains a duplicate, unsafe, or invalid file path."); continue; }
    const bytes = Buffer.byteLength(content, "utf8");
    total += bytes;
    if (bytes > MAX_FILE_BYTES || total > MAX_TOTAL_BYTES) { errors.push("The evidence snapshot exceeds the bounded source limits."); continue; }
    seen.add(path);
    normalizedFiles.push({ path, content, sha256: hash(content) });
  }
  if (errors.length) return { valid: false, errors };
  return { valid: true, value: { provider, model, action, findingId, revision, evidence: input.evidence || {}, trace: Array.isArray(input.trace) ? input.trace.slice(0, 32) : [], files: normalizedFiles, cloudConsent: input.cloudConsent === true, priorFailure: text(input.priorFailure, 4000), priorDiff: text(input.priorDiff, 24000) } };
}

function parseAgentJson(raw, required, label) {
  const value = typeof raw === "object" && raw ? raw : JSON.parse(String(raw || "").replace(/^```(?:json)?\s*/i, "").replace(/\s*```$/, ""));
  if (!value || typeof value !== "object" || Array.isArray(value) || required.some(key => !(key in value))) throw new Error(`${label} returned an incomplete structured response.`);
  return value;
}

function validateAnalysis(raw) {
  const value = parseAgentJson(raw, ["explanation", "severity", "confidence", "uncertainties"], "Detection Analysis Agent");
  if (typeof value.explanation !== "string" || !Array.isArray(value.uncertainties)) throw new Error("Detection Analysis Agent returned invalid fields.");
  return { explanation: text(value.explanation, 1600), severity: text(value.severity, 40), confidence: text(value.confidence, 40), uncertainties: value.uncertainties.map(item => text(item, 320)).filter(Boolean).slice(0, 8) };
}

function validateAttackPath(raw, input) {
  const value = parseAgentJson(raw, ["validated", "paths", "uncertainties"], "Attack Path Agent");
  if (typeof value.validated !== "boolean" || !Array.isArray(value.paths) || !Array.isArray(value.uncertainties)) throw new Error("Attack Path Agent returned invalid fields.");
  const allowed = new Set(input.files.map(file => file.path));
  const paths = value.paths.filter(item => item && Array.isArray(item.nodes)).map(item => ({ nodes: item.nodes.filter(node => allowed.has(text(node?.path, 500))).map(node => ({ path: text(node.path, 500), line: Number.isInteger(node.line) && node.line > 0 ? node.line : null })), summary: text(item.summary, 800) })).filter(item => item.nodes.length);
  return { validated: value.validated && paths.length > 0, paths, uncertainties: value.uncertainties.map(item => text(item, 320)).filter(Boolean).slice(0, 8) };
}

function validateFix(raw, input) {
  const value = parseAgentJson(raw, ["explanation"], "Fix Generation Agent");
  const tests = Array.isArray(value.tests) ? value.tests : [];
  const risks = Array.isArray(value.risks) ? value.risks : [];
  let unifiedDiff;
  let affectedFiles;
  let edits = Array.isArray(value.edits) && value.edits.length ? value.edits : null;
  if (!edits && typeof value.old_text === "string" && typeof value.new_text === "string") {
    // Single exact replacement format: one affected file, old_text must occur exactly once.
    const declared = (Array.isArray(value.affected_files) ? value.affected_files : []).map(item => safePath(item)).filter(Boolean);
    const target = declared.length === 1 ? input.files.find(file => file.path === declared[0]) : null;
    if (!target) throw new Error("The proposed patch must target exactly one file in the scanned snapshot.");
    if (!value.old_text || !value.new_text || value.old_text === value.new_text || value.old_text.length > 12000 || value.new_text.length > 12000 || target.content.split(value.old_text).length !== 2) throw new Error("The proposed exact source replacement must match the scanned file exactly once.");
    edits = [{ file: target.path, find: value.old_text, replace: value.new_text }];
  }
  if (edits) {
    // Preferred: exact find/replace edits; Kavach builds the diff.
    const built = diffFromEdits(input.files, edits);
    unifiedDiff = built.unified_diff;
    affectedFiles = built.affected_files;
  } else if (typeof value.unified_diff === "string" && value.unified_diff.trim()) {
    unifiedDiff = value.unified_diff;
    affectedFiles = (Array.isArray(value.affected_files) ? value.affected_files : []).map(item => safePath(item)).filter(Boolean);
  } else {
    throw new Error("Fix Generation Agent returned neither edits, an exact replacement, nor a unified diff.");
  }
  const allowed = new Set(input.files.map(file => file.path));
  // The patch must apply cleanly to the exact snapshot the agent saw; otherwise the agent is asked again.
  const changes = applyUnifiedDiff(input.files, unifiedDiff);
  const touched = changes.map(change => change.path);
  if (!affectedFiles.length) affectedFiles = touched;
  if (touched.some(item => !allowed.has(item)) || touched.some(item => !affectedFiles.includes(item))) throw new Error("The proposed patch targets a file outside the scanned snapshot or one it did not declare.");
  if (Buffer.byteLength(unifiedDiff, "utf8") > 24000) throw new Error("The proposed patch exceeds the bounded diff size.");
  if (input.priorDiff && unifiedDiff.trim() === input.priorDiff.trim()) throw new Error("This is exactly the fix that already failed verification. Change the approach.");
  const fix = { explanation: text(value.explanation, 1600), affected_files: touched, unified_diff: unifiedDiff, tests: tests.map(item => text(item, 320)).filter(Boolean).slice(0, 12), risks: risks.map(item => text(item, 320)).filter(Boolean).slice(0, 12), approval_required: true };
  // A single edit is also exposed as old_text/new_text for the built-in source repair handler.
  if (edits && edits.length === 1) { fix.old_text = edits[0].find; fix.new_text = edits[0].replace; }
  return fix;
}

const FIX_ATTEMPTS = 3;

export async function runAdkWorkflow({ input, callModel, timeoutMs = 30_000 }) {
  const checked = validateAdkInput(input);
  if (!checked.valid) return { state: "blocked", errors: checked.errors };
  if (typeof callModel !== "function") return { state: "unavailable", error: "The selected provider is unavailable; no fallback provider was used." };
  const value = checked.value;
  const call = async (agent, schema, feedback = "") => {
    let timer;
    try {
      const result = await Promise.race([Promise.resolve().then(() => callModel({ agent, input: value, ...(feedback ? { feedback } : {}) })), new Promise((_, reject) => { timer = setTimeout(() => reject(new Error("The selected provider timed out.")), timeoutMs); })]);
      if (Buffer.byteLength(JSON.stringify(result), "utf8") > MAX_RESPONSE_BYTES) throw new Error("The ADK agent response exceeded the bounded output limit.");
      return schema(result);
    } finally {
      clearTimeout(timer);
    }
  };
  try {
    const analysis = await call("detection-analysis", validateAnalysis);
    const attackPath = await call("attack-path", result => validateAttackPath(result, value));
    const output = { state: "completed", provider: value.provider, model: value.model, action: value.action, findingId: value.findingId, revision: value.revision, fileHashes: Object.fromEntries(value.files.map(file => [file.path, file.sha256])), analysis, attackPath };
    if (value.action === "propose-fix") {
      // A fix that does not parse or apply is sent back to the agent with the exact reason, a bounded number of times.
      const attempts = [];
      for (let attempt = 1; attempt <= FIX_ATTEMPTS && !output.fix; attempt++) {
        const feedback = attempts.length ? `Your previous fix was rejected: ${attempts.at(-1)} Return a corrected fix.` : value.priorFailure;
        try { output.fix = await call("fix-generation", result => validateFix(result, value), feedback); }
        catch (error) {
          if (/timed out/i.test(String(error?.message))) throw error;
          attempts.push(text(error?.message || "The fix was invalid.", 400));
        }
      }
      if (!output.fix) throw new Error(`The Fix Generation Agent did not produce a patch that applies after ${FIX_ATTEMPTS} attempts. Last problem: ${attempts.at(-1)}`);
      output.fix.attempts = attempts.length + 1;
      output.fix.rejected_attempts = attempts;
    }
    return output;
  } catch (error) {
    return { state: "failed", provider: value.provider, model: value.model, error: text(error?.message || "The ADK workflow failed.", 600) };
  }
}
