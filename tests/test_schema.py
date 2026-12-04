"""Unit tests for mcp_vcr.schema."""

from __future__ import annotations

import unittest

from mcp_vcr.schema import (
    compare_call_response,
    compare_tools_schema,
    compute_tools_token_budget,
    estimate_tokens,
)


class SchemaTests(unittest.TestCase):
    def test_token_budget_estimation(self) -> None:
        tools = [
            {
                "name": "ping",
                "description": "Ping service.",
                "inputSchema": {"type": "object", "properties": {}, "required": []},
            }
        ]
        budget = compute_tools_token_budget(tools)
        self.assertEqual(budget["tool_count"], 1)
        self.assertGreater(budget["total_tokens"], 0)
        self.assertEqual(budget["per_tool"]["ping"], estimate_tokens(tools[0]))

    def test_detects_breaking_schema_changes_and_token_bloat(self) -> None:
        recorded = [
            {
                "name": "read_note",
                "description": "Read note.",
                "inputSchema": {
                    "type": "object",
                    "properties": {"note_name": {"type": "string"}, "tag": {"type": "string"}},
                    "required": ["note_name"],
                },
            },
            {
                "name": "sum_numbers",
                "description": "Add.",
                "inputSchema": {"type": "object", "properties": {"a": {"type": "integer"}}, "required": ["a"]},
            },
        ]
        current = [
            {
                "name": "read_note",
                "description": "Read note. " + ("very verbose docs " * 30),
                "inputSchema": {
                    "type": "object",
                    "properties": {"note_name": {"type": "integer"}, "workspace": {"type": "string"}},
                    "required": ["note_name", "workspace"],
                },
            }
        ]
        findings, diff = compare_tools_schema(recorded, current, max_token_bloat_pct=25.0)
        codes = {f["code"] for f in findings}
        self.assertIn("E_TOOL_REMOVED", codes)
        self.assertIn("E_PARAM_REMOVED", codes)
        self.assertIn("E_PARAM_TYPE_CHANGED", codes)
        self.assertIn("E_NEW_REQUIRED_PARAM", codes)
        self.assertIn("W_TOKEN_BLOAT", codes)
        self.assertGreater(diff["bloat_pct"], 25.0)

    def test_compare_call_response_detects_error_and_key_drift(self) -> None:
        rec = {"jsonrpc": "2.0", "id": 3, "result": {"isError": False, "content": [{"type": "text", "text": "{\"ok\": true, \"count\": 1}"}]}}
        cur_err = {"jsonrpc": "2.0", "id": 3, "result": {"isError": True, "content": [{"type": "text", "text": "fail"}]}}
        f1 = compare_call_response("t", {}, rec, cur_err)
        self.assertEqual([x["code"] for x in f1], ["E_CALL_ERROR_DRIFT"])

        cur_key = {"jsonrpc": "2.0", "id": 3, "result": {"isError": False, "content": [{"type": "text", "text": "{\"ok\": true}"}]}}
        f2 = compare_call_response("t", {}, rec, cur_key)
        self.assertEqual([x["code"] for x in f2], ["E_CALL_KEY_REMOVED"])


if __name__ == "__main__":
    unittest.main()
