import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, mkdir, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { evaluateReaudit, findOriginalInAudit, reauditModel, reauditScope } from "../audit-recheck.mjs";
import { scanProject } from "../server.mjs";

const original = {
  fingerprint: "SRC-original", origin: "cloudflare-audit", title: "Command injection through report name", root_cause: "user supplied report name reaches child_process exec",
  path: "src/runner.js", files: ["src/routes.js", "src/runner.js"],
  trace: [{ kind: "entrypoint", file: "src/routes.js", line: 4 }, { kind: "sink", file: "src/runner.js", line: 3 }]
};
const covered = [{ status: "covered", starting_paths: ["src/routes.js", "src/runner.js"], reviewed_paths: ["src/runner.js"] }];

test("re-audit scope covers the trace and changed files within the 16-path limit", () => {
  assert.deepEqual(reauditScope(original, ["src/runner.js", "src/util.js", "../escape.js"]), ["src/runner.js", "src/routes.js", "src/util.js"]);
  assert.equal(reauditScope({ path: "a", files: Array.from({ length: 30 }, (_, i) => `f${i}`) }).length, 16);
});

test("re-audit uses the provider and model that produced the original audit", () => {
  assert.deepEqual(reauditModel({ modelReview: { provider: "ollama", model: "qwen" } }), { provider: "ollama", model: "qwen", cloud: false });
  assert.equal(reauditModel({ modelReview: { provider: "codex", model: "gpt" } }).cloud, true);
  assert.equal(reauditModel({ modelReview: { provider: "", model: "" } }), null);
});

test("fix is verified only when the audit covered the sink file and no longer reports the issue", () => {
  const clean = evaluateReaudit(original, { findings: [], coverage_ledger: covered });
  assert.equal(clean.state, "verified");
  const notCovered = evaluateReaudit(original, { findings: [], coverage_ledger: [{ status: "blocked", starting_paths: ["src/runner.js"] }], incomplete_reasons: ["Model budget exhausted."] });
  assert.equal(notCovered.state, "incomplete");
  assert.match(notCovered.message, /did not cover src\/runner\.js/);
  assert.equal(evaluateReaudit(original, null).state, "incomplete");
});

test("the same issue reported again with a new fingerprint still fails verification", () => {
  const moved = { fingerprint: "SRC-new", verdict: "needs_validation", title: "Report name command injection", trace: [{ kind: "entrypoint", file: "src/routes.js", line: 4 }, { kind: "sink", file: "src/runner.js", line: 6 }] };
  const result = evaluateReaudit(original, { findings: [moved], coverage_ledger: covered });
  assert.equal(result.state, "unresolved");
  assert.equal(result.match.fingerprint, "SRC-new");
  const similar = { fingerprint: "SRC-other", verdict: "confirmed", title: "Command injection via report name", root_cause: "report name reaches exec in child_process", trace: [{ kind: "entrypoint", file: "src/cli.js", line: 1 }, { kind: "sink", file: "src/runner.js", line: 9 }] };
  assert.equal(findOriginalInAudit(original, { findings: [similar] })?.fingerprint, "SRC-other");
});

test("unrelated or rejected findings do not block verification", () => {
  const unrelated = { fingerprint: "SRC-x", verdict: "needs_validation", title: "Missing rate limit on login", trace: [{ kind: "entrypoint", file: "src/auth.js", line: 2 }, { kind: "sink", file: "src/auth.js", line: 8 }] };
  const rejected = { fingerprint: "SRC-original", verdict: "rejected", title: "x" };
  assert.equal(evaluateReaudit(original, { findings: [unrelated, rejected], coverage_ledger: covered }).state, "verified");
});

test("scoped re-scan reads only the requested files and honours cancellation", async () => {
  const root = await mkdtemp(path.join(os.tmpdir(), "kavach-reaudit-"));
  try {
    await mkdir(path.join(root, "src"), { recursive: true });
    await writeFile(path.join(root, "package.json"), '{"name":"x","private":true}\n');
    await writeFile(path.join(root, "src", "runner.js"), "module.exports = 1;\n");
    await writeFile(path.join(root, "src", "other.js"), "module.exports = 2;\n");
    const scoped = await scanProject({ target: root, scope: "src/runner.js", osv: false, priorRuns: [] });
    assert.equal(scoped.coverage.filesRead, 1);
    const controller = new AbortController();
    controller.abort();
    await assert.rejects(scanProject({ target: root, osv: false, priorRuns: [], signal: controller.signal }), /cancel/i);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test("a verified re-audit says when the run itself had coverage gaps elsewhere", () => {
  const result = evaluateReaudit(original, { run_status: "incomplete", incomplete_reasons: ["One critic retained gaps."], findings: [], coverage_ledger: covered });
  assert.equal(result.state, "verified");
  assert.match(result.message, /run itself was incomplete \(One critic retained gaps\.\), but its coverage included src\/runner\.js/);
});
