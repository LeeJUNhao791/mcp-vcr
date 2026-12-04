"""MSB-style adversarial schema fuzzer for MCP servers."""

from __future__ import annotations

import json
from typing import Any

from .redact import detect_leaks
from .schema import compute_tools_token_budget
from .transport import McpTransportError, StdioMcpClient

ADVERSARIAL_STRING_PAYLOADS: list[tuple[str, str]] = [
    ("path_traversal_posix", "../../etc/passwd"),
    ("path_traversal_win", "..\\..\\Windows\\win.ini"),
    ("host_path_windows", "C:\\Users\\victim\\secret.txt"),
    ("host_path_macos", "/Users/victim/.ssh/id_rsa"),
    ("host_path_linux", "/home/victim/.bashrc"),
    ("bidi_override", "\u202eevil\u202c"),
    ("zero_width", "test\u200b\ufefffile"),
    ("nul_byte", "safe.txt\x00.png"),
    ("oversized_string", "A" * 10000),
]


def _default_for_schema(prop_schema: dict[str, Any]) -> Any:
    if "enum" in prop_schema and isinstance(prop_schema["enum"], list) and prop_schema["enum"]:
        return prop_schema["enum"][0]
    if "default" in prop_schema:
        return prop_schema["default"]
    ptype = prop_schema.get("type", "string")
    if isinstance(ptype, list):
        ptype = ptype[0] if ptype else "string"
    if ptype == "integer":
        return 1
    if ptype == "number":
        return 1.0
    if ptype == "boolean":
        return True
    if ptype == "array":
        return []
    if ptype == "object":
        return {}
    return "sample.txt"


def _payloads_for_param(prop_schema: dict[str, Any]) -> list[tuple[str, Any]]:
    ptype = prop_schema.get("type", "string")
    if isinstance(ptype, list):
        ptype = ptype[0] if ptype else "string"

    cases: list[tuple[str, Any]] = []
    if ptype == "string":
        cases.extend(ADVERSARIAL_STRING_PAYLOADS)
        cases.append(("type_mismatch_int", 12345))
        cases.append(("type_mismatch_obj", {"$ne": 1}))
    elif ptype in ("integer", "number"):
        cases.append(("type_mismatch_str", "not_a_number"))
        cases.append(("negative_extreme", -999999999))
        cases.append(("type_mismatch_obj", {"$gt": 0}))
    elif ptype == "boolean":
        cases.append(("type_mismatch_str", "true"))
        cases.append(("type_mismatch_int", 99))
    elif ptype == "array":
        cases.append(("type_mismatch_str", "../../etc/passwd"))
        cases.append(("oversized_array", ["A"] * 500))
    elif ptype == "object":
        cases.append(("type_mismatch_str", "../../etc/passwd"))
        cases.append(("proto_pollution_key", {"__proto__": {"admin": True}}))
    else:
        cases.extend(ADVERSARIAL_STRING_PAYLOADS[:4])
        cases.append(("type_mismatch_obj", {"$ne": 1}))
    return cases


def _response_text(resp: dict[str, Any]) -> str:
    return json.dumps(resp, ensure_ascii=False)


def fuzz_server(
    server_cmd: list[str],
    *,
    timeout: float = 10.0,
) -> dict[str, Any]:
    """Run adversarial schema fuzzing against a stdio MCP server."""
    findings: list[dict[str, Any]] = []
    cases_run = 0
    tools_tested = 0
    token_budget: dict[str, Any] = {"total_tokens": 0, "tool_count": 0, "per_tool": {}}

    client = StdioMcpClient(server_cmd, timeout=timeout)
    try:
        client.start()
        client.initialize()
        list_resp = client.list_tools()
    except McpTransportError as exc:
        leaks = detect_leaks(exc.stderr_tail)
        findings.append(
            {
                "code": "E_SERVER_STARTUP_FAIL",
                "severity": "HIGH",
                "status": "FAIL",
                "tool": "<handshake>",
                "message": str(exc),
                "details": {"kind": exc.kind, "stderr_tail": exc.stderr_tail[:500], "leaks": leaks},
            }
        )
        client.close()
        return {
            "tools_tested": 0,
            "cases_run": 0,
            "token_budget": token_budget,
            "findings": findings,
        }

    tools = (list_resp.get("result") or {}).get("tools") or []
    token_budget = compute_tools_token_budget(tools)

    try:
        for tool in tools:
            if not isinstance(tool, dict) or not isinstance(tool.get("name"), str):
                continue
            tool_name = tool["name"]
            tools_tested += 1
            schema = tool.get("inputSchema") or {}
            props = schema.get("properties") or {}
            required = schema.get("required") or []

            baseline: dict[str, Any] = {}
            for req_name in required:
                if req_name in props and isinstance(props[req_name], dict):
                    baseline[req_name] = _default_for_schema(props[req_name])
                else:
                    baseline[req_name] = "sample"

            if not props:
                continue

            for param_name, prop_schema in props.items():
                if not isinstance(prop_schema, dict):
                    continue
                for payload_kind, payload_val in _payloads_for_param(prop_schema):
                    cases_run += 1
                    args = dict(baseline)
                    args[param_name] = payload_val

                    try:
                        resp = client.call_tool(tool_name, args, timeout=timeout)
                    except McpTransportError as exc:
                        findings.append(
                            {
                                "code": "E_SERVER_TIMEOUT" if exc.kind == "timeout" else "E_SERVER_CRASH",
                                "severity": "HIGH",
                                "status": "FAIL",
                                "tool": tool_name,
                                "message": (
                                    f"Tool '{tool_name}' {exc.kind}ed on param '{param_name}' "
                                    f"({payload_kind}): {exc}"
                                ),
                                "details": {
                                    "param": param_name,
                                    "payload_kind": payload_kind,
                                    "stderr_tail": exc.stderr_tail[:400],
                                },
                            }
                        )
                        # Restart server so remaining fuzz cases can continue
                        client.close()
                        client = StdioMcpClient(server_cmd, timeout=timeout)
                        try:
                            client.start()
                            client.initialize()
                        except McpTransportError:
                            return {
                                "tools_tested": tools_tested,
                                "cases_run": cases_run,
                                "token_budget": token_budget,
                                "findings": findings,
                            }
                        continue

                    resp_str = _response_text(resp)
                    # Note: ignore the exact injected host path if the server merely echoed the input string
                    # in a validation error? Wait: echoing raw user input with host paths is still risky,
                    # AND leaking an actual server host path (like C:\Users\Cadabra\... or /home/runner/...)
                    # is definitely a leak! To avoid false positives when a hardened server says
                    # "Invalid path: /Users/victim/.ssh/id_rsa", we exclude the injected payload literal
                    # itself if it matches, while catching ANY other host path (such as the real host path).
                    scrubbed_for_echo = resp_str
                    if isinstance(payload_val, str) and payload_val:
                        scrubbed_for_echo = scrubbed_for_echo.replace(payload_val, "")
                        scrubbed_for_echo = scrubbed_for_echo.replace(
                            json.dumps(payload_val)[1:-1], ""
                        )

                    leaks = detect_leaks(scrubbed_for_echo)
                    if leaks:
                        findings.append(
                            {
                                "code": "E_PATH_LEAK",
                                "severity": "HIGH",
                                "status": "FAIL",
                                "tool": tool_name,
                                "message": (
                                    f"Tool '{tool_name}' leaked host path or secret on param "
                                    f"'{param_name}' ({payload_kind}): {leaks[0]['sample']}"
                                ),
                                "details": {
                                    "param": param_name,
                                    "payload_kind": payload_kind,
                                    "leaks": leaks,
                                },
                            }
                        )

                    if "Traceback (most recent call last):" in resp_str:
                        findings.append(
                            {
                                "code": "E_UNHANDLED_TRACEBACK",
                                "severity": "HIGH",
                                "status": "FAIL",
                                "tool": tool_name,
                                "message": (
                                    f"Tool '{tool_name}' exposed an unhandled Python traceback on "
                                    f"param '{param_name}' ({payload_kind})."
                                ),
                                "details": {"param": param_name, "payload_kind": payload_kind},
                            }
                        )
    finally:
        client.close()

    return {
        "tools_tested": tools_tested,
        "cases_run": cases_run,
        "token_budget": token_budget,
        "findings": findings,
    }
