"""JSON Schema drift detection and token budget estimation for MCP-VCR."""

from __future__ import annotations

import json
import math
from typing import Any


def estimate_tokens(obj: Any) -> int:
    """Deterministic ~4-char/token estimate for JSON-serializable MCP schemas."""
    if obj is None:
        return 0
    raw = json.dumps(obj, separators=(",", ":"), ensure_ascii=False, sort_keys=True)
    if not raw:
        return 0
    return max(1, math.ceil(len(raw) / 4))


def compute_tools_token_budget(tools: list[dict[str, Any]]) -> dict[str, Any]:
    """Compute total and per-tool token budget estimates for a tools/list array."""
    per_tool: dict[str, int] = {}
    for tool in tools:
        if not isinstance(tool, dict):
            continue
        name = str(tool.get("name", "<unnamed>"))
        per_tool[name] = estimate_tokens(tool)
    total = estimate_tokens(tools)
    return {
        "total_tokens": total,
        "tool_count": len(per_tool),
        "per_tool": per_tool,
    }


def _extract_tool_map(tools: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for tool in tools:
        if isinstance(tool, dict) and isinstance(tool.get("name"), str):
            out[tool["name"]] = tool
    return out


def compare_tools_schema(
    recorded_tools: list[dict[str, Any]],
    current_tools: list[dict[str, Any]],
    max_token_bloat_pct: float = 25.0,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Compare recorded vs current tools/list schemas and token budgets.

    Returns (findings, budget_diff).
    """
    findings: list[dict[str, Any]] = []
    rec_map = _extract_tool_map(recorded_tools)
    cur_map = _extract_tool_map(current_tools)

    rec_budget = compute_tools_token_budget(recorded_tools)
    cur_budget = compute_tools_token_budget(current_tools)
    rec_total = rec_budget["total_tokens"]
    cur_total = cur_budget["total_tokens"]
    bloat_pct = ((cur_total - rec_total) / rec_total * 100.0) if rec_total > 0 else 0.0

    budget_diff = {
        "recorded_tokens": rec_total,
        "current_tokens": cur_total,
        "delta_tokens": cur_total - rec_total,
        "bloat_pct": round(bloat_pct, 2),
        "max_token_bloat_pct": max_token_bloat_pct,
    }

    # 1. Removed tools
    for name in sorted(rec_map):
        if name not in cur_map:
            findings.append(
                {
                    "code": "E_TOOL_REMOVED",
                    "severity": "HIGH",
                    "status": "FAIL",
                    "tool": name,
                    "message": f"Tool '{name}' present in cassette was removed from tools/list.",
                }
            )
            continue

        rec_schema = rec_map[name].get("inputSchema") or {}
        cur_schema = cur_map[name].get("inputSchema") or {}
        rec_props = rec_schema.get("properties") or {}
        cur_props = cur_schema.get("properties") or {}
        rec_req = set(rec_schema.get("required") or [])
        cur_req = set(cur_schema.get("required") or [])

        # 2. Removed / renamed parameters
        for param in sorted(rec_props):
            if param not in cur_props:
                findings.append(
                    {
                        "code": "E_PARAM_REMOVED",
                        "severity": "HIGH",
                        "status": "FAIL",
                        "tool": name,
                        "message": f"Parameter '{param}' on tool '{name}' was removed or renamed.",
                        "details": {"param": param},
                    }
                )
            else:
                rec_type = rec_props[param].get("type")
                cur_type = cur_props[param].get("type")
                if rec_type is not None and cur_type is not None and rec_type != cur_type:
                    findings.append(
                        {
                            "code": "E_PARAM_TYPE_CHANGED",
                            "severity": "HIGH",
                            "status": "FAIL",
                            "tool": name,
                            "message": (
                                f"Parameter '{param}' on tool '{name}' changed type "
                                f"from '{rec_type}' to '{cur_type}'."
                            ),
                            "details": {"param": param, "from": rec_type, "to": cur_type},
                        }
                    )

        # 3. Newly required parameters (breaks existing callers)
        for param in sorted(cur_req - rec_req):
            findings.append(
                {
                    "code": "E_NEW_REQUIRED_PARAM",
                    "severity": "HIGH",
                    "status": "FAIL",
                    "tool": name,
                    "message": f"Parameter '{param}' on tool '{name}' became newly required.",
                    "details": {"param": param},
                }
            )

    # 4. Token bloat check
    if rec_total > 0 and bloat_pct > max_token_bloat_pct:
        findings.append(
            {
                "code": "W_TOKEN_BLOAT",
                "severity": "MEDIUM",
                "status": "FAIL",
                "tool": "*",
                "message": (
                    f"tools/list schema token budget grew by {bloat_pct:.1f}% "
                    f"({rec_total} -> {cur_total} tokens, limit {max_token_bloat_pct:.1f}%)."
                ),
                "details": budget_diff,
            }
        )

    return findings, budget_diff


def _try_parse_json_text(result: dict[str, Any]) -> dict[str, Any] | None:
    content = result.get("content")
    if not isinstance(content, list):
        return None
    for item in content:
        if isinstance(item, dict) and item.get("type") == "text" and isinstance(item.get("text"), str):
            try:
                parsed = json.loads(item["text"])
                if isinstance(parsed, dict):
                    return parsed
            except ValueError:
                return None
    return None


def compare_call_response(
    tool_name: str,
    arguments: dict[str, Any],
    recorded_resp: dict[str, Any],
    current_resp: dict[str, Any],
) -> list[dict[str, Any]]:
    """Detect contract drift between a recorded tools/call response and a live replay."""
    findings: list[dict[str, Any]] = []

    rec_has_err = "error" in recorded_resp and recorded_resp["error"] is not None
    cur_has_err = "error" in current_resp and current_resp["error"] is not None
    if rec_has_err != cur_has_err:
        findings.append(
            {
                "code": "E_CALL_JSONRPC_DRIFT",
                "severity": "HIGH",
                "status": "FAIL",
                "tool": tool_name,
                "message": (
                    f"Tool '{tool_name}' JSON-RPC error status drifted "
                    f"(recorded_error={rec_has_err}, current_error={cur_has_err})."
                ),
                "details": {"arguments": arguments},
            }
        )
        return findings

    if cur_has_err:
        return findings

    rec_res = recorded_resp.get("result") or {}
    cur_res = current_resp.get("result") or {}
    rec_is_err = bool(rec_res.get("isError", False))
    cur_is_err = bool(cur_res.get("isError", False))
    if rec_is_err != cur_is_err:
        findings.append(
            {
                "code": "E_CALL_ERROR_DRIFT",
                "severity": "HIGH",
                "status": "FAIL",
                "tool": tool_name,
                "message": (
                    f"Tool '{tool_name}' isError flag drifted "
                    f"(recorded={rec_is_err}, current={cur_is_err})."
                ),
                "details": {"arguments": arguments},
            }
        )
        return findings

    # Check structural JSON keys if the tool returns JSON text
    rec_json = _try_parse_json_text(rec_res)
    cur_json = _try_parse_json_text(cur_res)
    if rec_json is not None and cur_json is None:
        findings.append(
            {
                "code": "E_CALL_FORMAT_DRIFT",
                "severity": "HIGH",
                "status": "FAIL",
                "tool": tool_name,
                "message": f"Tool '{tool_name}' previously returned JSON text but now returns non-JSON.",
            }
        )
    elif rec_json is not None and cur_json is not None:
        missing_keys = sorted(set(rec_json.keys()) - set(cur_json.keys()))
        if missing_keys:
            findings.append(
                {
                    "code": "E_CALL_KEY_REMOVED",
                    "severity": "HIGH",
                    "status": "FAIL",
                    "tool": tool_name,
                    "message": (
                        f"Tool '{tool_name}' response JSON dropped keys: {', '.join(missing_keys)}."
                    ),
                    "details": {"missing_keys": missing_keys},
                }
            )

    return findings
