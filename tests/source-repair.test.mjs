import test from "node:test";
import assert from "node:assert/strict";
import { runSelfHealingPython, sourceFindingForRepair } from "../self-healing.mjs";
import { executeApprovedSourceRepair } from "../repair-sandbox.mjs";

const finding = {
  id: "source-command-1",
  category: "command-injection",
  language: "javascript",
  path: "src/runner.js",
  confirmed: true,
  verdict: "confirmed",
  patch: { old_text: "exec(userInput);", new_text: "execFile(binary, [userInput]);" }
};

test("source repair handler requires confirmed exact patch evidence", async () => {
  const result = await runSelfHealingPython("source_proposal", {
    finding,
    source_files: [{ path: "src/runner.js", content: "exec(userInput);\n" }]
  });
  assert.equal(result.status, "PROPOSAL_READY");
  assert.equal(result.proposal.handler, "javascript-command-injection");
});

test("source repair executes only in the isolated Docker workspace", async () => {
  const proposal = (await runSelfHealingPython("source_proposal", {
    finding,
    source_files: [{ path: "src/runner.js", content: "exec(userInput);\n" }]
  })).proposal;
  const result = await executeApprovedSourceRepair({
    proposal,
    files: [
      { path: "package.json", content: '{"name":"source-repair-fixture","private":true,"scripts":{"test":"node --test"}}\n' },
      { path: "src/runner.js", content: "exec(userInput);\n" },
      { path: "test/runner.test.js", content: "import test from 'node:test'; test('fixture', () => {});\n" }
    ],
    rescan: async () => ({ state: "verified", message: "Controlled source rescan passed." })
  });
  assert.equal(result.status, "VERIFIED");
  assert.equal(result.patch.path, "src/runner.js");
  assert.deepEqual(result.workspace.files, ["package.json", "src/runner.js", "test/runner.test.js"]);
});

test("source finding mapping does not convert an unresolved lead into confirmation", () => {
  const result = sourceFindingForRepair({ id: "run", source: {}, sourceFindings: [{ fingerprint: "lead-1", verdict: "needs_validation" }] }, "lead-1");
  assert.equal(result.confirmed, false);
});

test("source repair does not claim success when isolated tests fail", async () => {
  const proposal = (await runSelfHealingPython("source_proposal", {
    finding,
    source_files: [{ path: "src/runner.js", content: "exec(userInput);\n" }]
  })).proposal;
  const result = await executeApprovedSourceRepair({
    proposal,
    files: [
      { path: "package.json", content: '{"name":"source-repair-failure-fixture","private":true,"scripts":{"test":"node -e \\\"process.exit(17)\\\""}}\n' },
      { path: "src/runner.js", content: "exec(userInput);\n" }
    ]
  });
  assert.equal(result.status, "FAILED");
  assert.notEqual(result.status, "VERIFIED");
});

test("source repair rejects a snapshot whose original hash changed", async () => {
  const proposal = (await runSelfHealingPython("source_proposal", {
    finding,
    source_files: [{ path: "src/runner.js", content: "exec(userInput);\n" }]
  })).proposal;
  await assert.rejects(() => executeApprovedSourceRepair({
    proposal,
    files: [
      { path: "package.json", content: '{"name":"hash-fixture","private":true}\n' },
      { path: "src/runner.js", content: "exec(otherInput);\n" }
    ]
  }), /original hash/i);
});

test("source repair does not verify when the security rescan is unresolved", async () => {
  const sourceFiles = [{ path: "src/runner.js", content: "exec(userInput);\n" }];
  const proposal = (await runSelfHealingPython("source_proposal", { finding, source_files: sourceFiles })).proposal;
  const result = await executeApprovedSourceRepair({
    proposal,
    files: [
      { path: "package.json", content: '{"name":"rescan-fixture","private":true,"scripts":{"test":"node --test"}}\n' },
      ...sourceFiles,
      { path: "test/runner.test.js", content: "import test from 'node:test'; test('fixture', () => {});\n" }
    ],
    rescan: async () => ({ state: "unresolved", message: "The original finding remains." })
  });
  assert.notEqual(result.status, "VERIFIED");
  assert.equal(result.verification.state, "unresolved");
  assert.ok(result.verificationEvidence.mandatoryChecks.includes("security-rescan"));
});
