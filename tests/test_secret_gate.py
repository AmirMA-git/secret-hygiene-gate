import unittest
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import secret_gate  # noqa: E402


class TestSecretHygieneGate(unittest.TestCase):
    def test_detects_tokens_and_high_entropy_secrets(self) -> None:
        sample = (
            'OPENAI="sk-proj-1234567890abcdefghijklmnop1234"\n'
            'DATABASE_URL="postgres://admin:S3cr3tPass@db.internal:5432/prod"\n'
            'api_secret = "9xK2mP8qR4vT7wZ1nB5cL0yJ6hF3dG"\n'
        )
        findings = secret_gate.scan_text("config/example.env", sample)
        rule_ids = {f.rule_id for f in findings}
        self.assertIn("SEC-003", rule_ids)
        self.assertIn("SEC-005", rule_ids)
        self.assertIn("SEC-099", rule_ids)

        sarif = secret_gate.to_sarif(findings)
        self.assertEqual(sarif["version"], "2.1.0")


if __name__ == "__main__":
    unittest.main()
