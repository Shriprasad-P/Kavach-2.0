import unittest

from handlers import evaluate_patch_quality, source_repair_proposal


def finding(**overrides):
    value = {
        "id": "source-1",
        "category": "command-injection",
        "language": "javascript",
        "path": "src/runner.js",
        "confirmed": True,
        "patch": {
            "old_text": "exec(userInput);",
            "new_text": "execFile(binary, [userInput]);",
        },
    }
    value.update(overrides)
    return value


class HandlerTests(unittest.TestCase):
    def test_confirmed_javascript_command_injection_is_proposable(self):
        result = source_repair_proposal(finding(), [{"path": "src/runner.js", "content": "exec(userInput);\n"}])
        self.assertTrue(result["eligible"])
        self.assertEqual(result["handler"], "javascript-command-injection")
        self.assertEqual(result["risk_class"], "MEDIUM RISK")

    def test_unconfirmed_source_finding_is_blocked(self):
        result = source_repair_proposal(finding(confirmed=False), [{"path": "src/runner.js", "content": "exec(userInput);\n"}])
        self.assertFalse(result["eligible"])
        self.assertEqual(result["risk_class"], "BLOCKED")

    def test_patch_requires_exactly_one_match(self):
        result = source_repair_proposal(finding(), [{"path": "src/runner.js", "content": "exec(userInput);\nexec(userInput);\n"}])
        self.assertFalse(result["eligible"])
        self.assertIn("exactly once", " ".join(result["reasons"]))

    def test_unsafe_path_is_blocked(self):
        result = source_repair_proposal(finding(path="../runner.js"), [{"path": "../runner.js", "content": "exec(userInput);\n"}])
        self.assertFalse(result["eligible"])

    def test_patch_quality_separates_security_functional_and_code_quality(self):
        proposal = source_repair_proposal(finding(), [{"path": "src/runner.js", "content": "exec(userInput);\n"}])["proposal"]
        result = evaluate_patch_quality(finding(), proposal, [{"path": "src/runner.js", "content": "exec(userInput);\n"}])
        self.assertEqual(result["status"], "passed")
        self.assertIn("security", result)
        self.assertIn("functional", result)
        self.assertIn("code_quality", result)


if __name__ == "__main__":
    unittest.main()
