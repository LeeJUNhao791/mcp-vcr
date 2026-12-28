"""End-to-end CLI tests for record, replay, fuzz, and strict --out handling."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from mcp_vcr.cli import main

REPO_ROOT = Path(__file__).resolve().parent.parent
HARDENED = str(REPO_ROOT / "examples" / "hardened_mcp.py")
BUGGY = str(REPO_ROOT / "examples" / "buggy_mcp.py")
CALLS = str(REPO_ROOT / "examples" / "sample-calls.json")


class CliE2ETests(unittest.TestCase):
    def test_version_output(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-B", "-m", "mcp_vcr", "--version"],
            cwd=str(REPO_ROOT),
            text=True,
            capture_output=True,
            timeout=10,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        self.assertEqual(proc.stdout.strip(), "mcp-vcr 0.1.0")

    def test_record_replay_and_fuzz_pass_on_hardened(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            cassette = tmp_path / "cassette.json"
            rc_rec = main(
                ["record", "--out", str(cassette), "--script", CALLS, "--", sys.executable, "-B", HARDENED]
            )
            self.assertEqual(rc_rec, 0)
            self.assertTrue(cassette.is_file())
            data = json.loads(cassette.read_text(encoding="utf-8"))
            self.assertEqual(len(data["frames"]), 4)
            self.assertGreater(data["token_budget"]["total_tokens"], 0)

            rep_dir = tmp_path / "replay-report"
            rc_rep = main(
                ["replay", str(cassette), "--out", str(rep_dir), "--", sys.executable, "-B", HARDENED]
            )
            self.assertEqual(rc_rep, 0)
            for fname in ("report.json", "report.md", "report.html", "vcr-card.svg"):
                self.assertTrue((rep_dir / fname).is_file())
            html_text = (rep_dir / "report.html").read_text(encoding="utf-8")
            self.assertIn("Content-Security-Policy", html_text)
            self.assertNotIn("<script", html_text.lower())

            fuzz_dir = tmp_path / "fuzz-report"
            rc_fuzz = main(["fuzz", "--out", str(fuzz_dir), "--", sys.executable, "-B", HARDENED])
            self.assertEqual(rc_fuzz, 0)

    def test_replay_and_fuzz_fail_on_buggy(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            cassette = tmp_path / "cassette.json"
            self.assertEqual(
                main(["record", "--out", str(cassette), "--script", CALLS, "--", sys.executable, "-B", HARDENED]),
                0,
            )

            rep_dir = tmp_path / "buggy-replay"
            rc_rep = main(["replay", str(cassette), "--out", str(rep_dir), "--", sys.executable, "-B", BUGGY])
            self.assertEqual(rc_rep, 1)
            rep_json = json.loads((rep_dir / "report.json").read_text(encoding="utf-8"))
            codes = {f["code"] for f in rep_json["findings"]}
            self.assertIn("E_TOOL_REMOVED", codes)
            self.assertIn("E_NEW_REQUIRED_PARAM", codes)

            fuzz_dir = tmp_path / "buggy-fuzz"
            rc_fuzz = main(["fuzz", "--out", str(fuzz_dir), "--", sys.executable, "-B", BUGGY])
            self.assertEqual(rc_fuzz, 1)
            fuzz_json = json.loads((fuzz_dir / "report.json").read_text(encoding="utf-8"))
            fcodes = {f["code"] for f in fuzz_json["findings"]}
            self.assertIn("E_PATH_LEAK", fcodes)
            self.assertIn("E_SERVER_CRASH", fcodes)

    def test_out_refuses_existing_directory(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            existing = Path(tmp) / "already-here"
            existing.mkdir()
            rc = main(["fuzz", "--out", str(existing), "--", sys.executable, "-B", HARDENED])
            self.assertEqual(rc, 2)

    def test_transparent_stdio_proxy_record(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cassette = Path(tmp) / "proxy.json"
            stdin_payload = "\n".join(
                [
                    json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
                    json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}),
                    json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": 3,
                            "method": "tools/call",
                            "params": {"name": "sum_numbers", "arguments": {"a": 2, "b": 3}},
                        }
                    ),
                ]
            ) + "\n"
            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    "-m",
                    "mcp_vcr",
                    "record",
                    "--out",
                    str(cassette),
                    "--",
                    sys.executable,
                    "-B",
                    HARDENED,
                ],
                cwd=str(REPO_ROOT),
                input=stdin_payload,
                text=True,
                capture_output=True,
                timeout=15,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            data = json.loads(cassette.read_text(encoding="utf-8"))
            self.assertEqual(data["mode"], "proxy")
            self.assertEqual(len(data["frames"]), 3)


if __name__ == "__main__":
    unittest.main()
