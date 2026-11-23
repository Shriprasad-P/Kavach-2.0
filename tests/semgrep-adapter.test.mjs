import test from "node:test";
import assert from "node:assert/strict";
import { normalizeSemgrepResults } from "../semgrep-adapter.mjs";

test("Semgrep normalizer rejects paths outside the snapshot", () => {
  const findings = normalizeSemgrepResults({ results: [{ check_id: "x", path: "../secret.js", start: { line: 1 }, end: { line: 1 }, extra: {} }] }, "/tmp/snapshot");
  assert.equal(findings.length, 0);
});

test("Semgrep normalizer emits validated normalized evidence", () => {
  const findings = normalizeSemgrepResults({ results: [{ check_id: "javascript.xss", path: "src/app.js", start: { line: 3, col: 2 }, end: { line: 3, col: 12 }, extra: { severity: "WARNING", message: "unsafe sink", metadata: { category: "xss" } } }] }, "/tmp/snapshot");
  assert.equal(findings.length, 1);
  assert.equal(findings[0].engine, "semgrep");
  assert.equal(findings[0].source_location.path, "src/app.js");
  assert.equal(findings[0].status, "needs_validation");
});
