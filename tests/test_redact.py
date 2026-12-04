"""Unit tests for mcp_vcr.redact."""

from __future__ import annotations

import unittest

from mcp_vcr.redact import REDACTED_PATH, REDACTED_SECRET, detect_leaks, redact_text, redact_value


class RedactTests(unittest.TestCase):
    def test_redacts_windows_and_posix_user_paths(self) -> None:
        samples = [
            r"Error reading C:\Users\alice\Documents\key.pem",
            "Error reading C:/Users/alice/Documents/key.pem",
            "Error reading /Users/alice/.ssh/id_rsa",
            "Error reading /home/ci-runner/.config/secret.json",
        ]
        for s in samples:
            redacted, count = redact_text(s)
            self.assertGreaterEqual(count, 1)
            self.assertIn(REDACTED_PATH, redacted)
            self.assertEqual(detect_leaks(redacted), [])

    def test_redacts_secret_prefixes(self) -> None:
        secrets = [
            "ghp_1234567890abcdef",
            "github_pat_11ABCDEF_xyz",
            "sk-proj-abcdef123456",
            "AKIAIOSFODNN7EXAMPLE",
            "AIzaSyDummyKey123456789",
        ]
        for sec in secrets:
            redacted, count = redact_text(f"token={sec}")
            self.assertEqual(count, 1)
            self.assertIn(REDACTED_SECRET, redacted)
            self.assertNotIn(sec, redacted)

    def test_redact_value_recursive(self) -> None:
        payload = {
            "path": "/home/bob/project/data.txt",
            "nested": [{"auth": "sk-secret123456"}, 42, True],
        }
        redacted, count = redact_value(payload)
        self.assertEqual(count, 2)
        self.assertEqual(redacted["path"], REDACTED_PATH)
        self.assertEqual(redacted["nested"][0]["auth"], REDACTED_SECRET)
        self.assertEqual(redacted["nested"][1], 42)


if __name__ == "__main__":
    unittest.main()
