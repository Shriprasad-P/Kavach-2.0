import crypto from "node:crypto";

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
  return { valid: true, value: { provider, model, action, findingId, revision, evidence: input.evidence || {}, trace: Array.isArray(input.trace) ? input.trace.slice(0, 32) : [], files: normalizedFiles, cloudConsent: input.cloudConsent === true } };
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
  const value = parseAgentJson(raw, ["explanation", "affected_files", "unified_diff", "old_text", "new_text", "tests", "risks"], "Fix Generation Agent");
  if (!Array.isArray(value.affected_files) || typeof value.unified_diff !== "string" || typeof value.old_text !== "string" || typeof value.new_text !== "string" || !Array.isArray(value.tests) || !Array.isArray(value.risks)) throw new Error("Fix Generation Agent returned invalid fields.");
  const allowed = new Set(input.files.map(file => file.path));
  const affectedFiles = value.affected_files.map(item => safePath(item)).filter(Boolean);
  const target = affectedFiles.length === 1 ? input.files.find(file => file.path === affectedFiles[0]) : null;
  if (!target || !allowed.has(affectedFiles[0])) throw new Error("The proposed patch must target exactly one file in the scanned snapshot.");
  if (!value.old_text || !value.new_text || value.old_text === value.new_text || value.old_text.length > 12000 || value.new_text.length > 12000 || target.content.split(value.old_text).length !== 2) throw new Error("The proposed exact source replacement must match the scanned file exactly once.");
  return { explanation: text(value.explanation, 1600), affected_files: affectedFiles, unified_diff: text(value.unified_diff, 24000), old_text: value.old_text, new_text: value.new_text, tests: value.tests.map(item => text(item, 320)).filter(Boolean).slice(0, 12), risks: value.risks.map(item => text(item, 320)).filter(Boolean).slice(0, 12), approval_required: true };
}

export async function runAdkWorkflow({ input, callModel, timeoutMs = 30_000 }) {
  const checked = validateAdkInput(input);
  if (!checked.valid) return { state: "blocked", errors: checked.errors };
  if (typeof callModel !== "function") return { state: "unavailable", error: "The selected provider is unavailable; no fallback provider was used." };
  const value = checked.value;
  const call = async (agent, schema) => {
    let timer;
    try {
      const result = await Promise.race([Promise.resolve().then(() => callModel({ agent, input: value })), new Promise((_, reject) => { timer = setTimeout(() => reject(new Error("The selected provider timed out.")), timeoutMs); })]);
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
    if (value.action === "propose-fix") output.fix = await call("fix-generation", result => validateFix(result, value));
    return output;
  } catch (error) {
    return { state: "failed", provider: value.provider, model: value.model, error: text(error?.message || "The ADK workflow failed.", 600) };
  }
}
