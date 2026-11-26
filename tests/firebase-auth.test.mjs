import test from "node:test";
import assert from "node:assert/strict";
import { firebaseValueConfigured, localScanBypassEnabled } from "../firebase-auth.mjs";

test("Firebase example placeholders are not treated as credentials", () => {
  for (const value of ["your-firebase-project-id", "your-firebase-web-api-key", "change-this", "placeholder value"]) {
    assert.equal(firebaseValueConfigured(value), false);
  }
});

test("Firebase configuration accepts supplied values and rejects empty values", () => {
  assert.equal(firebaseValueConfigured("project-123"), true);
  assert.equal(firebaseValueConfigured("AIzaSyExampleKey"), true);
  assert.equal(firebaseValueConfigured("   "), false);
});

test("local scan bypass is opt-in and refused in production", () => {
  assert.equal(localScanBypassEnabled({ KAVACH_LOCAL_SCAN_BYPASS: "true", NODE_ENV: "development" }), true);
  assert.equal(localScanBypassEnabled({ KAVACH_LOCAL_SCAN_BYPASS: "true", NODE_ENV: "production" }), false);
  assert.equal(localScanBypassEnabled({ KAVACH_LOCAL_SCAN_BYPASS: "false", NODE_ENV: "development" }), false);
});
