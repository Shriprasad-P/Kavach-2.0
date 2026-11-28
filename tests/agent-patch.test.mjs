import test from "node:test";
import assert from "node:assert/strict";
import { AGENT_PATCH_HANDLER, agentEvidenceFiles, applyUnifiedDiff, buildAgentPatchProposal, parseUnifiedDiff, sameSourceFinding } from "../agent-patch.mjs";
import { executeApprovedAgentPatch } from "../repair-sandbox.mjs";
import { auditFindingForRepair } from "../self-healing.mjs";

const runner = "const { exec } = require('child_process');\nfunction run(userInput) {\n  exec('ls ' + userInput);\n}\nmodule.exports = { run };\n";
const diff = [
  "--- a/src/runner.js",
  "+++ b/src/runner.js",
  "@@ -1,4 +1,4 @@",
  "-const { exec } = require('child_process');",
  "+const { execFile } = require('child_process');",
  " function run(userInput) {",
  "-  exec('ls ' + userInput);",
  "+  execFile('ls', [userInput]);",
  " }",
  ""
].join("\n");
const snapshot = [
  { path: "package.json", content: '{"name":"agent-fixture","private":true,"scripts":{"test":"node --test"}}\n' },
  { path: "src/runner.js", content: runner },
  { path: "test/runner.test.js", content: "import test from 'node:test'; test('fixture', () => {});\n" }
];

test("agent diff applies exactly to the scanned snapshot", () => {
  const [change] = applyUnifiedDiff(snapshot, diff);
  assert.equal(change.path, "src/runner.js");
  assert.match(change.to, /execFile\('ls', \[userInput\]\)/);
  assert.doesNotMatch(change.to, /exec\('ls ' \+/);
  assert.ok(change.to.endsWith("module.exports = { run };\n"));
});

test("agent diff applies when line numbers drift but context is unique", () => {
  const shifted = [{ path: "src/runner.js", content: "// header\n// more\n" + runner }];
  const [change] = applyUnifiedDiff(shifted, diff);
  assert.match(change.to, /^\/\/ header\n\/\/ more\nconst \{ execFile \}/);
});

test("agent diff is rejected when it does not match, escapes the snapshot, or creates files", () => {
  assert.throws(() => applyUnifiedDiff([{ path: "src/runner.js", content: "changed\n" }], diff), /does not match/);
  assert.throws(() => applyUnifiedDiff(snapshot, diff.replaceAll("src/runner.js", "src/other.js")), /not in the scanned snapshot/);
  assert.throws(() => parseUnifiedDiff(diff.replaceAll("a/src/runner.js", "a/../etc/passwd").replaceAll("b/src/runner.js", "b/../etc/passwd")), /unsafe/);
  assert.throws(() => parseUnifiedDiff("--- /dev/null\n+++ b/new.js\n@@ -0,0 +1 @@\n+x\n"), /existing files/);
});

test("agent proposal pins original hashes and refuses manifest edits", () => {
  const proposal = buildAgentPatchProposal({ fix: { unified_diff: diff, affected_files: ["src/runner.js"], explanation: "Use execFile", tests: [], risks: [] }, files: snapshot, workflow: { provider: "ollama", model: "m" } });
  assert.equal(proposal.handler, AGENT_PATCH_HANDLER);
  assert.equal(proposal.risk_class, "HIGH RISK");
  assert.deepEqual(proposal.affected_files, ["src/runner.js"]);
  assert.match(proposal.expected_original_hashes["src/runner.js"], /^[a-f0-9]{64}$/);
  const manifestDiff = "--- a/package.json\n+++ b/package.json\n@@ -1 +1 @@\n-" + snapshot[0].content.trim() + "\n+{\"name\":\"x\"}\n";
  assert.throws(() => buildAgentPatchProposal({ fix: { unified_diff: manifestDiff, affected_files: ["package.json"] }, files: snapshot }), /manifests/);
  assert.throws(() => buildAgentPatchProposal({ fix: { unified_diff: diff, affected_files: ["src/other.js"] }, files: snapshot }), /did not declare/);
});

test("approved agent patch is applied only in a disposable workspace", async () => {
  const proposal = buildAgentPatchProposal({ fix: { unified_diff: diff, affected_files: ["src/runner.js"] }, files: snapshot });
  const result = await executeApprovedAgentPatch({ proposal, files: snapshot, rescan: async () => ({ state: "verified", message: "Controlled rescan passed." }) });
  assert.ok(["VERIFIED", "NEEDS_DEVELOPER_REVIEW", "FAILED"].includes(result.status), result.status);
  assert.deepEqual(result.patch.files, ["src/runner.js"]);
  assert.equal(result.checks.find(check => check.name === "agent-patch-applied")?.status, "passed");
  if (result.status === "NEEDS_DEVELOPER_REVIEW") assert.equal(result.checks.find(check => check.name === "source-project-tests")?.status, "blocked");
  assert.equal(snapshot[1].content, runner, "the caller's snapshot must not be mutated");
});

test("approved agent patch refuses a snapshot that changed after approval", async () => {
  const proposal = buildAgentPatchProposal({ fix: { unified_diff: diff, affected_files: ["src/runner.js"] }, files: snapshot });
  const tampered = snapshot.map(file => file.path === "src/runner.js" ? { ...file, content: runner + "// edited\n" } : file);
  await assert.rejects(executeApprovedAgentPatch({ proposal, files: tampered }), /expected original hash/);
});

test("miscounted hunk headers still apply when every context line matches", () => {
  const [change] = applyUnifiedDiff(snapshot, diff.replace("@@ -1,4 +1,4 @@", "@@ -1,9 +1,2 @@"));
  assert.match(change.to, /execFile\('ls', \[userInput\]\)/);
  assert.throws(() => applyUnifiedDiff(snapshot, diff.replace(" function run(userInput) {", " function run(input) {")), /does not match/);
});

test("CRLF files keep their line endings", () => {
  const [change] = applyUnifiedDiff([{ path: "src/runner.js", content: runner.replaceAll("\n", "\r\n") }], diff);
  assert.ok(change.to.includes("execFile('ls', [userInput]);\r\n"));
  assert.ok(!/[^\r]\n/.test(change.to));
});

test("Cloudflare audit findings resolve to agent-repairable findings by fingerprint", () => {
  const result = { id: "run", source: { label: "x" }, audit: { findings: [
    { fingerprint: "fp-cmd", verdict: "needs_validation", title: "Command injection", claimed_root_cause: "user input reaches exec", trace: [{ kind: "entrypoint", file: "src/server.js", line: 3 }, { kind: "sink", file: "src/runner.js", line: 3 }], evidence: [{ file: "src/runner.js", line: 3, description: "exec" }] },
    { fingerprint: "fp-rejected", verdict: "rejected", title: "No" }
  ] } };
  const finding = auditFindingForRepair(result, "fp-cmd");
  assert.equal(finding.origin, "cloudflare-audit");
  assert.equal(finding.findingId, "fp-cmd");
  assert.equal(finding.path, "src/runner.js");
  assert.deepEqual(finding.files, ["src/server.js", "src/runner.js"]);
  assert.equal(auditFindingForRepair(result, "fp-rejected"), null);
  assert.equal(auditFindingForRepair(result, "missing"), null);
});

test("agent patch on a project without tests is only partially verified", async () => {
  const files = [{ path: "app/runner.py", content: "import os\ndef run(x):\n    os.system('ls ' + x)\n" }];
  const pyDiff = "--- a/app/runner.py\n+++ b/app/runner.py\n@@ -1,3 +1,4 @@\n import os\n+import subprocess\n def run(x):\n-    os.system('ls ' + x)\n+    subprocess.run(['ls', x], check=False)\n";
  const proposal = buildAgentPatchProposal({ fix: { unified_diff: pyDiff, affected_files: ["app/runner.py"] }, files });
  const result = await executeApprovedAgentPatch({ proposal, files, rescan: async () => ({ state: "incomplete", message: "Re-run the audit." }) });
  assert.equal(result.status, "PARTIALLY_VERIFIED");
  assert.equal(result.checks.find(check => check.name === "source-project-tests")?.status, "not-available");
  assert.equal(result.checks.find(check => check.name === "security-rescan")?.status, "incomplete");
});

test("agent evidence always includes the finding's files even in large projects", () => {
  const pool = Array.from({ length: 60 }, (_, i) => ({ path: `src/f${i}.js`, content: "x" })).concat([{ path: "deep/z/runner.js", content: "exec(x)" }, { path: "package.json", content: "{}" }]);
  const chosen = agentEvidenceFiles({ path: "deep/z/runner.js", trace: [{ file: "src/f59.js" }] }, pool);
  assert.equal(chosen.length, 24);
  assert.equal(chosen[0].path, "src/f59.js");
  assert.ok(chosen.some(file => file.path === "deep/z/runner.js"));
  assert.ok(chosen.some(file => file.path === "package.json"));
  assert.deepEqual(agentEvidenceFiles({ path: "missing.js" }, pool), []);
});

test("rescan matching survives line shifts so a moved but unfixed lead is not reported as fixed", () => {
  const original = { id: "candidate-exec-aaa", rule: "exec", path: "src/runner.js", line: 3, evidence: "exec('ls ' + userInput);" };
  assert.equal(sameSourceFinding({ id: "candidate-exec-bbb", rule: "exec", path: "src/runner.js", line: 5, evidence: "exec('ls ' + userInput);" }, original), true);
  assert.equal(sameSourceFinding({ id: "candidate-exec-ccc", rule: "exec", path: "src/runner.js", line: 3, evidence: "execFile('ls', [userInput]);" }, original), false);
});

test("a failed agent fix produces feedback for the next attempt", async () => {
  const { priorFailureFeedback } = await import("../agent-patch.mjs");
  const job = { status: "FAILED", proposal: { handler: AGENT_PATCH_HANDLER, unified_diff: "--- a/x\n+++ b/x\n" } };
  const feedback = priorFailureFeedback(job, [{ checks: [{ name: "source-project-tests", status: "failed", mandatory: true, detail: "cat: can't open 'reports/q1txt'" }, { name: "isolated-workspace", status: "passed", mandatory: true }] }]);
  assert.match(feedback, /did not pass verification/);
  assert.match(feedback, /source-project-tests failed:\n  cat: can't open 'reports\/q1txt'/);
  assert.doesNotMatch(feedback, /isolated-workspace/);
  assert.equal(priorFailureFeedback({ ...job, status: "VERIFIED" }, []), "");
  assert.equal(priorFailureFeedback({ status: "FAILED", proposal: { handler: "npm-dependency" } }, []), "");
});

test("feedback keeps the informative lines from a long test log", async () => {
  const { keyErrorLines } = await import("../agent-patch.mjs");
  const log = "> test\n> node --test\nTAP version 13\n# Subtest: shows an existing report\nnot ok 1 - shows an existing report\n  duration_ms: 0.6\n  error: 'execFile is not defined'\n  name: 'ReferenceError'\n  stack: |-\n    showReport (/repair/src/runner.js:4:3)";
  const lines = keyErrorLines(log);
  assert.match(lines, /not ok 1 - shows an existing report/);
  assert.match(lines, /execFile is not defined/);
  assert.doesNotMatch(lines, /TAP version|duration_ms/);
});
