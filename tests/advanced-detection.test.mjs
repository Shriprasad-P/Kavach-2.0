import test from "node:test";
import assert from "node:assert/strict";
import { analyzeJavaScriptFile, analyzeJavaScriptFiles } from "../advanced-detection.mjs";
import { normalizeFinding, validateFindingCollection } from "../normalized-finding.mjs";

test("AST taint detector finds a request value reaching a SQL sink", () => {
  const result = analyzeJavaScriptFile("src/routes.js", "function run(req, db) { const id = req.query.id; return db.query(`select ${id}`); }");
  assert.equal(result.errors.length, 0);
  assert.equal(result.findings[0].category, "sql-injection");
  assert.equal(result.findings[0].status, "needs_validation");
  assert.equal(result.findings[0].source_location.path, "src/routes.js");
});

test("supported sanitizer breaks the simple taint flow", () => {
  const result = analyzeJavaScriptFile("src/render.ts", "function render(req, res) { const value = escapeHtml(req.query.name); res.send(value); }");
  assert.equal(result.findings.length, 0);
});

test("parse errors are returned without throwing", () => {
  const result = analyzeJavaScriptFile("broken.ts", "function broken( {");
  assert.equal(result.findings.length, 0);
  assert.equal(result.errors.length, 1);
});

test("multiple files are normalized and deduplicated", () => {
  const result = analyzeJavaScriptFiles([
    { path: "a.js", content: "const x = req.body.x; exec(x);" },
    { path: "a.js", content: "const x = req.body.x; exec(x);" }
  ]);
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].schema, "kavach-finding/v1");
});

test("normalized findings reject absolute and traversal paths", () => {
  assert.throws(() => normalizeFinding({ source_location: { path: "../secret.js", line: 1 }, sink_location: { path: "src/app.js", line: 2 } }));
  assert.throws(() => normalizeFinding({ source_location: { path: "/tmp/app.js", line: 1 }, sink_location: { path: "src/app.js", line: 2 } }));
});

test("finding collection validation rejects duplicates and unsupported schemas", () => {
  const finding = normalizeFinding({ rule_id: "test", category: "test", source_location: { path: "src/app.js", line: 1 }, sink_location: { path: "src/app.js", line: 2 } });
  const result = validateFindingCollection([finding, finding, { ...finding, schema: "unknown/v9" }]);
  assert.equal(result.findings.length, 1);
  assert.equal(result.errors.length, 2);
});
