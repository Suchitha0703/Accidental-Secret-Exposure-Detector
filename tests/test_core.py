import os
import tempfile
import unittest

from scanner.entropy_analyzer import calculate_entropy
from scanner.pattern_detector import detect_in_line
from scanner.risk_classifier import mask_secret
from scanner.scan_engine import scan_path
from scanner.validator import placeholder_reason

FAKE_AWS = "AKIA" + "IOSFODNN7EXAMPLE"
FAKE_PASSWORD = "Tr0ub4" + "dor&9x"  # secretscan:ignore


def rules_found(line):
    return [finding["rule"] for finding in detect_in_line(line)]


class CoreTests(unittest.TestCase):
    def test_mask_hides_secret(self):
        self.assertEqual(mask_secret("abc"), "***")
        self.assertEqual(mask_secret(FAKE_AWS), "AKIA" + "*" * 8)

    def test_entropy(self):
        self.assertEqual(calculate_entropy(""), 0.0)
        self.assertEqual(calculate_entropy("aaaa"), 0.0)
        self.assertAlmostEqual(calculate_entropy("ab"), 1.0)

    def test_detects_aws_key(self):
        self.assertIn("AWS Access Key ID", rules_found(f"key = {FAKE_AWS}"))

    def test_detects_quoted_password(self):
        line = f'db_password = "{FAKE_PASSWORD}"'
        self.assertIn("Password (quoted)", rules_found(line))

    def test_ignores_normal_code(self):
        self.assertEqual(rules_found("total = price * quantity"), [])

    def test_skips_very_long_line(self):
        self.assertEqual(rules_found(FAKE_AWS + " " * 2000), [])

    def test_placeholders(self):
        self.assertIsNotNone(placeholder_reason("${DB_PASS}"))
        self.assertIsNone(placeholder_reason(FAKE_PASSWORD))

    def test_result_has_no_raw_secret(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "app.py")
            with open(path, "w", encoding="utf-8") as file:
                file.write(f'key = "{FAKE_AWS}"\n')
            result = scan_path(folder)
        self.assertTrue(result["findings"])
        self.assertNotIn(FAKE_AWS, str(result))


if __name__ == "__main__":
    unittest.main()
