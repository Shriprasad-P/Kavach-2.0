import test from "node:test";
import assert from "node:assert/strict";
import { parseDependencies, fixedVersionsOf, classifyOsvAdvisory } from "../server.mjs";
import { runSelfHealingPython } from "../self-healing.mjs";

const advisory = {
  id: "GHSA-6j4f-fj2g-mc7p",
  affected: [{ ranges: [{ events: [{ introduced: "0" }, { fixed: "1.1.19" }] }] }],
};

function packageFile(value) {
  return { path: "package.json", content: JSON.stringify(value) };
}

function lockFile(value) {
  return { path: "package-lock.json", content: JSON.stringify(value) };
}

test("OSV range events preserve the verified brace-expansion fix", () => {
  assert.deepEqual(fixedVersionsOf(advisory), ["1.1.19"]);
});

test("npm v3 lockfile identifies a direct dependency and its exact path", () => {
  const dependencies = parseDependencies([
    packageFile({ dependencies: { "brace-expansion": "1.1.18" } }),
    lockFile({ lockfileVersion: 3, packages: {
      "": { dependencies: { "brace-expansion": "1.1.18" } },
      "node_modules/brace-expansion": { name: "brace-expansion", version: "1.1.18" }
    } })
  ]);
  const finding = dependencies.find(item => item.name === "brace-expansion");
  assert.equal(finding.direct, true);
  assert.equal(finding.transitive, false);
  assert.equal(finding.lockfilePath, "node_modules/brace-expansion");
  assert.equal(finding.packageConstraint, "1.1.18");
});

test("npm v3 lockfile traces a transitive dependency to its parent chain", () => {
  const dependencies = parseDependencies([
    packageFile({ dependencies: { glob: "10.3.10" } }),
    lockFile({ lockfileVersion: 3, packages: {
      "": { dependencies: { glob: "10.3.10" } },
      "node_modules/glob": { name: "glob", version: "10.3.10", dependencies: { "brace-expansion": "^2.0.1" } },
      "node_modules/glob/node_modules/brace-expansion": { name: "brace-expansion", version: "2.1.4" }
    } })
  ]);
  const finding = dependencies.find(item => item.name === "brace-expansion");
  assert.equal(finding.direct, false);
  assert.equal(finding.transitive, true);
  assert.equal(finding.parentPackage, "glob");
  assert.equal(finding.lockfilePath, "node_modules/glob/node_modules/brace-expansion");
  assert.deepEqual(finding.dependencyChains[0].map(item => item.name), ["glob", "brace-expansion"]);
});

test("transitive repair eligibility explains the missing safe parent update path", async () => {
  const result = await runSelfHealingPython("eligibility", {
    finding: {
      id: "GHSA-6j4f-fj2g-mc7p", advisoryId: "GHSA-6j4f-fj2g-mc7p", ecosystem: "npm",
      package: "brace-expansion", version: "2.1.4", manifest: "package-lock.json", fixedVersions: ["2.1.5"], verdict: "confirmed",
      direct: false, transitive: true, parentPackage: "glob", lockfilePath: "node_modules/glob/node_modules/brace-expansion"
    },
    source_files: [packageFile({ dependencies: { glob: "10.3.10" } })]
  });
  assert.equal(result.eligible, false);
  assert.equal(result.risk_class, "BLOCKED");
  assert.match(result.reasons.join(" "), /transitive.*safely.*update/i);
  assert.doesNotMatch(result.reasons.join(" "), /package\.json does not declare/i);
});

test("an advisory without a verified fix remains blocked without inventing a version", async () => {
  const result = await runSelfHealingPython("eligibility", {
    finding: { id: "GHSA-6j4f-fj2g-mc7p", ecosystem: "npm", package: "brace-expansion", version: "1.1.18", fixedVersions: [], verdict: "confirmed", direct: true, lockfilePath: "node_modules/brace-expansion" },
    source_files: [packageFile({ dependencies: { "brace-expansion": "1.1.18" } })]
  });
  assert.equal(result.eligible, false);
  assert.equal(result.fixed_version, null);
  assert.match(result.reasons.join(" "), /fixed version/i);
});

test("invalid, missing, mismatched, and repeated lockfile records are diagnosed", () => {
  const missing = parseDependencies([packageFile({ dependencies: { glob: "10.3.10" } })]);
  assert.ok(missing.diagnostics.some(item => item.type === "missing-lockfile"));
  const invalid = parseDependencies([packageFile({ dependencies: { glob: "10.3.10" } }), { path: "package-lock.json", content: "{" }]);
  assert.ok(invalid.diagnostics.some(item => item.type === "invalid-lockfile"));
  const mismatch = parseDependencies([packageFile({ dependencies: { glob: "10.3.10" } }), lockFile({ lockfileVersion: 3, packages: { "": { dependencies: { glob: "10.3.10" } }, "node_modules/glob": { name: "glob", version: "10.3.9" } } })]);
  assert.ok(mismatch.diagnostics.some(item => item.type === "package-lock-mismatch"));
  const repeated = parseDependencies([packageFile({ dependencies: { glob: "10.3.10" } }), lockFile({ lockfileVersion: 3, packages: { "": { dependencies: { glob: "10.3.10" } }, "node_modules/glob": { name: "glob", version: "10.3.10", dependencies: { "brace-expansion": "^2.0.1" } }, "node_modules/glob/node_modules/brace-expansion": { name: "brace-expansion", version: "2.1.4" }, "node_modules/other/node_modules/brace-expansion": { name: "brace-expansion", version: "2.1.4" } } })]);
  const instances = repeated.filter(item => item.name === "brace-expansion");
  assert.equal(instances.length, 1);
  assert.ok(instances[0].locations.length >= 1);
});

test("OSV classification handles multiple ranges and selects only fixes above the installed version", () => {
  const result = classifyOsvAdvisory({ affected: [{ package: { name: "x", ecosystem: "npm" }, ranges: [
    { type: "SEMVER", events: [{ introduced: "0" }, { fixed: "1.2.0" }] },
    { type: "SEMVER", events: [{ introduced: "2.0.0" }, { fixed: "2.1.0" }] }
  ] }] }, { name: "x", ecosystem: "npm", version: "1.1.0" });
  assert.equal(result.status, "VERIFIED_FIX_AVAILABLE");
  assert.deepEqual(result.fixedVersions, ["1.2.0"]);
  assert.equal(result.affectedRanges.length, 2);
});

test("OSV last_affected without fixed event is no-fix", () => {
  const result = classifyOsvAdvisory({ affected: [{ package: { name: "x", ecosystem: "npm" }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { last_affected: "1.0.0" }] }] }] }, { name: "x", ecosystem: "npm", version: "1.0.0" });
  assert.equal(result.status, "NO_FIX_RECORDED");
  assert.deepEqual(result.fixedVersions, []);
});

test("withdrawn advisories are not active findings", () => {
  const result = classifyOsvAdvisory({ withdrawn: "2026-01-01T00:00:00Z", affected: [] }, { name: "x", ecosystem: "npm", version: "1.0.0" });
  assert.equal(result.status, "VERSION_NOT_AFFECTED");
  assert.equal(result.withdrawn, true);
});

test("installed versions outside OSV ranges are not affected", () => {
  const result = classifyOsvAdvisory({ affected: [{ package: { name: "x", ecosystem: "npm" }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "1.0.0" }] }] }] }, { name: "x", ecosystem: "npm", version: "1.1.0" });
  assert.equal(result.status, "VERSION_NOT_AFFECTED");
});

test("invalid advisory data is explicit parsing error", () => {
  const result = classifyOsvAdvisory({ affected: [{ package: { name: "x", ecosystem: "npm" }, ranges: [{ type: "SEMVER", events: [{ introduced: "not-a-version" }] }] }] }, { name: "x", ecosystem: "npm", version: "1.0.0" });
  assert.equal(result.status, "ADVISORY_DATA_INCOMPLETE");
});

test("invalid installed version is a parsing error", () => {
  const result = classifyOsvAdvisory({ affected: [{ package: { name: "x", ecosystem: "npm" }, versions: ["1.0.0"] }] }, { name: "x", ecosystem: "npm", version: "not-semver" });
  assert.equal(result.status, "PARSING_ERROR");
});

test("advisory package identity mismatch is incomplete", () => {
  const result = classifyOsvAdvisory({ affected: [{ package: { name: "other", ecosystem: "npm" }, versions: ["1.0.0"] }] }, { name: "x", ecosystem: "npm", version: "1.0.0" });
  assert.equal(result.status, "ADVISORY_DATA_INCOMPLETE");
});

test("lockfile graph is usable without node_modules", () => {
  const dependencies = parseDependencies([packageFile({ dependencies: { x: "1.0.0" } }), lockFile({ lockfileVersion: 1, dependencies: { x: { version: "1.0.0" } } })]);
  assert.equal(dependencies.find(item => item.name === "x")?.version, "1.0.0");
  assert.equal(dependencies.diagnostics.length, 0);
});
