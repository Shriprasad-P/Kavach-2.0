import test from "node:test";
import assert from "node:assert/strict";
import { readFeatureFlags } from "../feature-flags.mjs";

test("Kavach 2.0 feature flags are disabled by default", () => {
  assert.deepEqual(readFeatureFlags({}), {
    advancedDetection: false,
    semgrep: false,
    attackPathExplorer: false,
    aiFixAgent: false
  });
});

test("feature flags accept explicit opt-in values only", () => {
  assert.deepEqual(readFeatureFlags({
    KAVACH_ADVANCED_DETECTION: "true",
    KAVACH_SEMGREP: "yes",
    KAVACH_ATTACK_PATH_EXPLORER: "1",
    KAVACH_AI_FIX_AGENT: "on"
  }), {
    advancedDetection: true,
    semgrep: true,
    attackPathExplorer: true,
    aiFixAgent: true
  });
});

test("false-like feature flag values remain disabled", () => {
  assert.deepEqual(readFeatureFlags({
    KAVACH_ADVANCED_DETECTION: "false",
    KAVACH_SEMGREP: "no",
    KAVACH_ATTACK_PATH_EXPLORER: "off",
    KAVACH_AI_FIX_AGENT: "0"
  }), {
    advancedDetection: false,
    semgrep: false,
    attackPathExplorer: false,
    aiFixAgent: false
  });
});
