import test from "node:test";
import assert from "node:assert/strict";
import { runAdkWorkflow, validateAdkInput } from "../adk-bridge.mjs";

const input = { provider: "ollama", model: "local-test", action: "propose-fix", findingId: "finding-1", revision: "rev-1", files: [{ path: "src/app.js", content: "const value = input;\n" }], evidence: { line: 1 }, trace: [] };
const responses = {
  "detection-analysis": { explanation: "The input reaches the recorded sink.", severity: "HIGH", confidence: "high", uncertainties: [] },
  "attack-path": { validated: true, paths: [{ nodes: [{ path: "src/app.js", line: 1 }], summary: "Validated source location." }], uncertainties: [] },
  "fix-generation": { explanation: "Add the existing validation guard.", affected_files: ["src/app.js"], unified_diff: "--- a/src/app.js\n+++ b/src/app.js", old_text: "const value = input;", new_text: "const value = String(input);", tests: ["npm test"], risks: ["Behavior may change for invalid input."] }
};

test("ADK input records provider, model, revision and file hashes", () => {
  const result = validateAdkInput(input);
  assert.equal(result.valid, true);
  assert.match(result.value.files[0].sha256, /^[a-f0-9]{64}$/);
});

test("ADK bridge runs analysis, attack-path and fix agents without applying a patch", async () => {
  const result = await runAdkWorkflow({ input, callModel: async ({ agent }) => responses[agent] });
  assert.equal(result.state, "completed");
  assert.equal(result.fix.approval_required, true);
  assert.equal(result.fileHashes["src/app.js"].length, 64);
});

test("cloud providers require explicit consent and no provider fallback occurs", async () => {
  const blocked = await runAdkWorkflow({ input: { ...input, provider: "gemini-cli", cloudConsent: false }, callModel: async () => responses["detection-analysis"] });
  assert.equal(blocked.state, "blocked");
  const unavailable = await runAdkWorkflow({ input, callModel: null });
  assert.equal(unavailable.state, "unavailable");
});

test("ADK fix must include a single exact replacement in the scanned file", async () => {
  const missingPatch = await runAdkWorkflow({ input, callModel: async ({ agent }) => agent === "fix-generation" ? { ...responses[agent], old_text: "missing" } : responses[agent] });
  assert.equal(missingPatch.state, "failed");
  assert.match(missingPatch.error, /match the scanned file exactly once/i);
  const multipleMatches = await runAdkWorkflow({ input: { ...input, files: [{ path: "src/app.js", content: "const value = input;\nconst value = input;\n" }] }, callModel: async ({ agent }) => responses[agent] });
  assert.equal(multipleMatches.state, "failed");
});

test("ADK bridge rejects unsafe patch targets and unvalidated paths", async () => {
  const unsafe = await runAdkWorkflow({ input: { ...input, files: [{ path: "../secret.js", content: "x" }] }, callModel: async () => responses["detection-analysis"] });
  assert.equal(unsafe.state, "blocked");
  const invalidPath = await runAdkWorkflow({ input, callModel: async ({ agent }) => agent === "attack-path" ? { validated: true, paths: [{ nodes: [{ path: "other.js", line: 1 }] }], uncertainties: [] } : responses[agent] });
  assert.equal(invalidPath.state, "completed");
  assert.equal(invalidPath.attackPath.validated, false);
});
