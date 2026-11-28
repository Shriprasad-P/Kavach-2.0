import test from "node:test";
import assert from "node:assert/strict";
import { advisoryFindingEvidence, matchingAdvisoryFindings } from "../repair-verification.mjs";

const original = { id: "CVE-2021-23337", advisoryId: "GHSA-35jh-r3h4-6jhm", package: "lodash", version: "4.17.20" };

test("rescan keeps the original affected version unresolved", () => {
  const findings = [{ ...original, manifest: "package-lock.json", lockfilePath: "node_modules/lodash" }];
  assert.equal(matchingAdvisoryFindings(findings, original).length, 1);
});

test("rescan reports a different still-affected version of the same advisory", () => {
  const findings = [{ ...original, version: "4.17.19", dependencyChains: [["app", "lodash"]] }];
  const matching = matchingAdvisoryFindings(findings, original);
  assert.equal(matching.length, 1);
  assert.equal(advisoryFindingEvidence(matching)[0].version, "4.17.19");
});

test("rescan ignores other packages and advisories", () => {
  const findings = [
    { ...original, package: "other-package" },
    { ...original, advisoryId: "GHSA-other", id: "CVE-0000-0000" }
  ];
  assert.deepEqual(matchingAdvisoryFindings(findings, original), []);
});
