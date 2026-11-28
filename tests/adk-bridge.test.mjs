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

const editsFix = { explanation: "Add the existing validation guard.", edits: [{ file: "src/app.js", find: "const value = input;", replace: "const value = validate(input);" }], tests: ["npm test"], risks: ["Behavior may change for invalid input."] };

test("fix agent edits become a reviewed unified diff", async () => {
  const result = await runAdkWorkflow({ input, callModel: async ({ agent }) => agent === "fix-generation" ? editsFix : responses[agent] });
  assert.deepEqual(result.fix.affected_files, ["src/app.js"]);
  assert.match(result.fix.unified_diff, /^--- a\/src\/app\.js\n\+\+\+ b\/src\/app\.js\n@@ -1,1 \+1,1 @@\n-const value = input;\n\+const value = validate\(input\);\n$/);
  assert.equal(result.fix.attempts, 1);
});

test("a fix that does not apply is sent back to the agent with the reason", async () => {
  const feedbacks = [];
  let calls = 0;
  const result = await runAdkWorkflow({ input, callModel: async ({ agent, feedback }) => {
    if (agent !== "fix-generation") return responses[agent];
    calls += 1;
    if (feedback) feedbacks.push(feedback);
    return calls === 1 ? { explanation: "x", edits: [{ file: "src/app.js", find: "const val = input;", replace: "y" }] } : editsFix;
  } });
  assert.equal(result.state, "completed");
  assert.equal(result.fix.attempts, 2);
  assert.match(feedbacks[0], /not found in src\/app\.js/);
});

test("the fix agent stops after a bounded number of invalid attempts", async () => {
  const result = await runAdkWorkflow({ input, callModel: async ({ agent }) => agent === "fix-generation" ? { explanation: "x", unified_diff: "@@ -1 +1 @@\n-a\n+b\n" } : responses[agent] });
  assert.equal(result.state, "failed");
  assert.match(result.error, /after 3 attempts/);
});

test("the fix agent may not resubmit the fix that already failed verification", async () => {
  const first = await runAdkWorkflow({ input, callModel: async ({ agent }) => agent === "fix-generation" ? editsFix : responses[agent] });
  let calls = 0;
  const retry = await runAdkWorkflow({ input: { ...input, priorFailure: "tests failed", priorDiff: first.fix.unified_diff }, callModel: async ({ agent, feedback }) => {
    if (agent !== "fix-generation") return responses[agent];
    calls += 1;
    return calls === 1 ? editsFix : { explanation: "different", edits: [{ file: "src/app.js", find: "const value = input;", replace: "const value = String(input);" }] };
  } });
  assert.equal(retry.state, "completed");
  assert.equal(retry.fix.attempts, 2);
  assert.match(retry.fix.rejected_attempts[0], /already failed verification/);
  assert.match(retry.fix.unified_diff, /String\(input\)/);
});

test("a single exact replacement is turned into a diff and kept as old_text/new_text", async () => {
  const result = await runAdkWorkflow({ input, callModel: async ({ agent }) => responses[agent] });
  assert.equal(result.state, "completed");
  assert.equal(result.fix.old_text, "const value = input;");
  assert.equal(result.fix.new_text, "const value = String(input);");
  assert.match(result.fix.unified_diff, /^--- a\/src\/app\.js\n\+\+\+ b\/src\/app\.js\n@@ -1,1 \+1,1 @@\n-const value = input;\n\+const value = String\(input\);\n$/);
});
