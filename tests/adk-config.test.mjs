import test from "node:test";
import assert from "node:assert/strict";
import { evaluateAdkConfiguration, selectedAdkRuntime } from "../adk-config.mjs";

const dependency = { installed: true, detail: "2.15.0" };
const base = { KAVACH_AI_FIX_AGENT: "true", KAVACH_ADK_BRIDGE: "true" };

test("ADK diagnostic distinguishes disabled feature and bridge", () => {
  assert.equal(evaluateAdkConfiguration({ env: { KAVACH_AI_FIX_AGENT: "false" }, dependency, provider: "ollama", model: "local" }).status, "DISABLED");
  assert.match(evaluateAdkConfiguration({ env: { ...base, KAVACH_ADK_BRIDGE: "false" }, dependency, provider: "ollama", model: "local" }).requirements[0], /restart/i);
});

test("ADK diagnostic identifies dependency, provider and model requirements", () => {
  assert.equal(evaluateAdkConfiguration({ env: base, dependency: { installed: false }, provider: "ollama", model: "local" }).status, "DEPENDENCIES_MISSING");
  assert.equal(evaluateAdkConfiguration({ env: base, dependency, provider: "", model: "" }).status, "CONFIGURATION_REQUIRED");
  assert.equal(evaluateAdkConfiguration({ env: base, dependency, provider: "ollama", model: "" }).status, "CONFIGURATION_REQUIRED");
});

test("Gemini CLI readiness uses the CLI sign-in instead of requiring an API key", () => {
  const result = evaluateAdkConfiguration({ env: base, dependency, provider: "gemini-cli", model: "gemini-2.5-flash" });
  assert.equal(result.status, "READY");
  assert.deepEqual(result.requirements, []);
});

test("ADK diagnostic never returns secret values", () => {
  const result = evaluateAdkConfiguration({ env: { ...base, GOOGLE_API_KEY: "secret-value" }, dependency, provider: "ollama", model: "local" });
  assert.equal(JSON.stringify(result).includes("secret-value"), false);
  assert.equal(result.secretsRedacted, true);
});

test("Google ADK runtime is enabled only for the loopback Ollama provider", () => {
  assert.equal(selectedAdkRuntime("ollama", base), "google-adk-local");
  assert.equal(selectedAdkRuntime("gemini-cli", base), "provider-agent-bridge");
  assert.equal(selectedAdkRuntime("ollama", { ...base, KAVACH_ADK_RUNTIME: "false" }), "provider-agent-bridge");
});
