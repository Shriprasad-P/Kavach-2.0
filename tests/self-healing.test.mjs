import test from "node:test";
import assert from "node:assert/strict";
import { findingForRepair, runSelfHealingPython } from "../self-healing.mjs";

function resultFor(verdict = "confirmed") {
  return {
    id: "11111111-1111-4111-8111-111111111111",
    source: { label: "controlled-fixture", kind: "folder" },
    dependencies: [
      { ecosystem: "npm", name: "example-package", version: "1.0.0", source: "package.json" },
      { ecosystem: "npm", name: "example-package", version: "1.0.0", source: "package-lock.json" }
    ],
    cveFindings: [{
      id: "CVE-2026-1234", advisoryId: "GHSA-example", ecosystem: "npm", package: "example-package",
      version: "1.0.0", manifest: "package-lock.json", fixedVersions: ["1.0.2"], severity: "HIGH",
      summary: "Controlled affected dependency", reference: "https://osv.dev/vulnerability/GHSA-example", verdict
    }]
  };
}

test("maps an exact OSV dependency finding to a repair input", () => {
  const finding = findingForRepair(resultFor(), "CVE-2026-1234");
  assert.equal(finding.verdict, "confirmed");
  assert.deepEqual(finding.manifests, ["package.json", "package-lock.json"]);
  assert.equal(finding.confirmed, true);
});

test("Python engine returns a verified fixed-version proposal", async () => {
  const finding = findingForRepair(resultFor(), "CVE-2026-1234");
  const proposal = await runSelfHealingPython("proposal", {
    finding,
    source_files: [{ path: "package.json", content: '{"dependencies":{"example-package":"1.0.0"}}' }]
  });
  assert.equal(proposal.status, "PROPOSAL_READY");
  assert.equal(proposal.proposal.to_version, "1.0.2");
});

test("Python engine refuses an unconfirmed source lead", async () => {
  const finding = findingForRepair(resultFor("needs_validation"), "CVE-2026-1234");
  finding.verdict = "needs_validation";
  finding.confirmed = false;
  const eligibility = await runSelfHealingPython("eligibility", { finding });
  assert.equal(eligibility.eligible, false);
  assert.match(eligibility.reasons.join(" "), /not confirmed/i);
});

test("dependency proposal includes review evidence and validates deterministically", async () => {
  const finding = findingForRepair(resultFor(), "CVE-2026-1234");
  const sourceFiles = [{ path: "package.json", content: '{"dependencies":{"example-package":"1.0.0"}}' }];
  const proposal = await runSelfHealingPython("proposal", { finding, source_files: sourceFiles });
  assert.equal(proposal.proposal.finding_id, "CVE-2026-1234");
  assert.deepEqual(proposal.proposal.target_file_paths, ["package-lock.json", "package.json"]);
  assert.equal(typeof proposal.proposal.expected_original_hashes["package.json"], "string");
  assert.match(proposal.proposal.unified_diff, /example-package/);
  assert.ok(proposal.proposal.proposed_tests.length > 0);
  const validation = await runSelfHealingPython("validate_proposal", { finding, proposal: proposal.proposal, source_files: sourceFiles });
  assert.equal(validation.valid, true);
});

test("invalid finding IDs do not become repair inputs", () => {
  assert.equal(findingForRepair(resultFor(), "not-a-real-finding"), null);
});
