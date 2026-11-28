import { access, readFile } from "node:fs/promises";
import { spawn } from "node:child_process";
import path from "node:path";

const PINNED = "google-adk[openai]==2.15.0";
const PROVIDERS = new Set(["ollama", "mlx", "apple-fm", "codex", "gemini-cli"]);

export function selectedAdkRuntime(provider, env = process.env) {
  const enabled = !["0", "false", "off", "no"].includes(String(env.KAVACH_ADK_RUNTIME ?? "local").trim().toLowerCase());
  return enabled && String(provider || "").trim() === "ollama" ? "google-adk-local" : "provider-agent-bridge";
}

function checkPythonDependency(python = process.env.KAVACH_PYTHON || "python3") {
  return new Promise(resolve => {
    const child = spawn(python, ["-c", "import google.adk; from google.adk.integrations.openai import OpenAILlm; print(getattr(google.adk, '__version__', 'installed'))"], { env: { ...process.env, PYTHONPATH: "" }, stdio: ["ignore", "pipe", "pipe"] });
    let output = "";
    const timer = setTimeout(() => { child.kill("SIGTERM"); resolve({ installed: false, detail: "Dependency check timed out." }); }, 15_000);
    child.stdout.on("data", chunk => { output += chunk.toString("utf8").slice(0, 120); });
    child.on("error", error => { clearTimeout(timer); resolve({ installed: false, detail: error.code === "ENOENT" ? "Python is not available." : "ADK import failed." }); });
    child.on("close", code => { clearTimeout(timer); resolve(code === 0 ? { installed: true, detail: output.trim() || "installed" } : { installed: false, detail: "google.adk could not be imported by the configured Python." }); });
  });
}

export function evaluateAdkConfiguration({ env = process.env, dependency, provider = "", model = "" } = {}) {
  const featureEnabled = !["0", "false", "off", "no"].includes(String(env.KAVACH_AI_FIX_AGENT ?? "true").trim().toLowerCase());
  const bridgeEnabled = !["0", "false", "off", "no"].includes(String(env.KAVACH_ADK_BRIDGE ?? "true").trim().toLowerCase());
  const providerId = String(provider || "").trim();
  const modelId = String(model || "").trim();
  const requirements = [];
  let status = "READY";
  if (!featureEnabled) { status = "DISABLED"; requirements.push("Enable the ADK self-repair feature in the review controls."); }
  else if (!bridgeEnabled) { status = "DISABLED"; requirements.push("Set KAVACH_ADK_BRIDGE=true and restart Kavach."); }
  else if (!dependency?.installed) { status = "DEPENDENCIES_MISSING"; requirements.push(`Install the pinned dependency ${PINNED} in the configured Python environment.`); }
  else if (!PROVIDERS.has(providerId)) { status = "CONFIGURATION_REQUIRED"; requirements.push("Select a supported provider."); }
  else if (!modelId) { status = "CONFIGURATION_REQUIRED"; requirements.push("Select a model; Kavach will not choose one silently."); }
  const runtime = selectedAdkRuntime(providerId, env);
  return { status, featureEnabled, bridgeEnabled, runtime, dependency: { required: PINNED, installed: dependency?.installed === true, detail: dependency?.detail || "not checked" }, provider: providerId || null, model: modelId || null, requirements, restartRequired: !bridgeEnabled && featureEnabled, sourceProcessing: runtime === "google-adk-local" ? "local-only" : "provider-dependent", secretsRedacted: true };
}

export async function inspectAdkConfiguration({ env = process.env, root = process.cwd(), provider = "", model = "", python } = {}) {
  let dependency = await checkPythonDependency(python);
  try {
    const requirements = await readFile(path.join(root, "requirements-adk.txt"), "utf8");
    if (!requirements.includes(PINNED)) dependency = { installed: false, detail: "The repository does not declare the pinned ADK dependency." };
  } catch { dependency = { installed: false, detail: "requirements-adk.txt is missing." }; }
  return evaluateAdkConfiguration({ env, dependency, provider, model });
}
