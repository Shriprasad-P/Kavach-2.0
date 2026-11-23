import test from "node:test";
import assert from "node:assert/strict";
import { evaluateAdvancedDetection } from "../benchmarks/advanced-detection.mjs";

test("advanced detector benchmark reports held-out precision and recall", () => {
  const result = evaluateAdvancedDetection();
  assert.equal(result.cases.length, 10);
  assert.deepEqual(result.confusion, { tp: 5, fp: 0, fn: 0, tn: 5 });
  assert.equal(result.metrics.precision, 1);
  assert.equal(result.metrics.recall, 1);
  assert.equal(result.metrics.f1, 1);
});
