import test from "node:test";
import assert from "node:assert/strict";
import { parseRepairResponse, runRepairProvider } from "../repair-agent.mjs";

test("mock repair provider accepts the required structured response", async () => {
  const result = await runRepairProvider(async () => JSON.stringify({ explanation: "Use the verified fixed version.", compatibility_risks: ["Behavior may change."] }));
  assert.equal(result.state, "completed");
  assert.equal(result.compatibility_risks.length, 1);
});

test("mock provider failures are explicit and bounded", async () => {
  assert.equal((await runRepairProvider(null)).state, "unavailable");
  assert.match((await runRepairProvider(async () => "not json")).error, /malformed JSON/i);
  assert.match((await runRepairProvider(async () => JSON.stringify({ explanation: "missing risks" }))).error, /required fields/i);
  assert.match((await runRepairProvider(() => new Promise(() => {}), { timeoutMs: 5 })).error, /timed out/i);
  assert.match((await runRepairProvider(async () => "x".repeat(200), { maxResponseBytes: 32 })).error, /bounded output/i);
  assert.throws(() => parseRepairResponse(JSON.stringify({ explanation: "bad risk", compatibility_risks: [""] })), /invalid compatibility risk/i);
});
