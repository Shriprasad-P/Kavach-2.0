import unittest

from engine import create_proposal, evaluate_finding, generate_report, validate_proposal


def finding(**overrides):
    value = {
        "id": "CVE-2026-1234",
        "advisoryId": "GHSA-example",
        "ecosystem": "npm",
        "package": "example-package",
        "version": "1.0.0",
        "manifest": "package-lock.json",
        "fixedVersions": ["1.0.2", "1.1.0"],
        "severity": "HIGH",
        "summary": "The installed version is affected.",
        "verdict": "confirmed",
    }
    value.update(overrides)
    return value


class EngineTests(unittest.TestCase):
    def test_eligible_confirmed_npm_finding_uses_verified_fixed_version(self):
        result = evaluate_finding(finding())
        self.assertTrue(result["eligible"])
        self.assertEqual(result["fixed_version"], "1.0.2")

    def test_unconfirmed_finding_is_not_eligible(self):
        result = evaluate_finding(finding(verdict="needs_validation"))
        self.assertFalse(result["eligible"])
        self.assertIn("not confirmed", " ".join(result["reasons"]))

    def test_missing_fixed_version_is_not_eligible(self):
        result = evaluate_finding(finding(fixedVersions=[]))
        self.assertFalse(result["eligible"])
        self.assertIn("fixed version", " ".join(result["reasons"]))

    def test_dependency_constraint_must_be_exact_when_source_is_supplied(self):
        source = [{"path": "package.json", "content": '{"dependencies":{"example-package":"^1.0.0"}}'}]
        result = evaluate_finding(finding(), source)
        self.assertFalse(result["eligible"])
        self.assertIn("exact package.json version", " ".join(result["reasons"]))

    def test_proposal_cannot_change_verified_target(self):
        result = create_proposal(finding())
        proposal = result["proposal"]
        proposal["to_version"] = "9.9.9"
        self.assertFalse(validate_proposal(finding(), proposal)["valid"])

    def test_risk_class_is_low_for_patch_upgrade(self):
        result = evaluate_finding(finding())
        self.assertEqual(result["risk_class"], "LOW RISK")

    def test_major_upgrade_is_high_risk(self):
        result = evaluate_finding(finding(fixedVersions=["2.0.0"]))
        self.assertEqual(result["risk_class"], "HIGH RISK")

    def test_ineligible_repair_is_blocked(self):
        result = evaluate_finding(finding(fixedVersions=[]))
        self.assertEqual(result["risk_class"], "BLOCKED")

    def test_blocked_proposal_cannot_be_valid(self):
        proposal = create_proposal(finding(fixedVersions=[]))["proposal"]
        self.assertIsNone(proposal)

    def test_report_records_failure_without_claiming_success(self):
        report = generate_report({"job_id": "job-1", "finding": finding()}, "FAILED", [{"name": "tests", "status": "failed", "detail": "exit 1"}])
        self.assertIn("Final status: FAILED", report)
        self.assertIn("tests: failed", report)
        self.assertNotIn("VERIFIED", report)


if __name__ == "__main__":
    unittest.main()

