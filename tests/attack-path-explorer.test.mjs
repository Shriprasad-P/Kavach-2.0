import test from "node:test";
import assert from "node:assert/strict";
import { analyzeJavaScriptFile } from "../advanced-detection.mjs";
import { buildAttackPaths } from "../attack-path-explorer.mjs";

test("attack path explorer builds a bounded, non-confirming source-to-sink path", () => {
  const finding = analyzeJavaScriptFile("src/route.js", "const id = req.query.id; db.query('select ' + id);").findings[0];
  const result = buildAttackPaths([finding], { scanId: "scan-1" });
  assert.equal(result.errors.length, 0);
  assert.equal(result.paths.length, 1);
  assert.equal(result.paths[0].reachability, "observed-static-flow");
  assert.equal(result.paths[0].status, "needs_validation");
  assert.equal(result.paths[0].scan_id, "scan-1");
});

test("attack path explorer rejects unsafe locations", () => {
  const result = buildAttackPaths([{ id: "bad", source_location: { path: "../secret.js", line: 1 }, sink_location: { path: "src/app.js", line: 2 } }]);
  assert.equal(result.paths.length, 0);
  assert.equal(result.errors.length, 1);
});
