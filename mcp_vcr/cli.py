"""Command-line interface for MCP-VCR."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any

from . import __version__
from .fuzzer import fuzz_server
from .report import OutputExistsError, write_report_bundle
from .schema import compare_call_response, compare_tools_schema, compute_tools_token_budget
from .transport import McpTransportError, StdioMcpClient, record_scripted, run_stdio_proxy


def _split_server_cmd(argv: list[str]) -> tuple[list[str], list[str]]:
    if "--" in argv:
        idx = argv.index("--")
        return argv[:idx], argv[idx + 1 :]
    return argv, []


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mcp-vcr",
        description="Deterministic record/replay & security fuzzer for MCP servers (zero pip deps).",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="subcommand", required=True)

    rec = sub.add_parser("record", help="Record MCP initialize, tools/list, and tools/call frames.")
    rec.add_argument("--out", required=True, help="Output cassette JSON file path.")
    rec.add_argument("--script", help="Optional calls JSON file for deterministic offline recording.")
    rec.add_argument("--timeout", type=float, default=15.0, help="Per-request timeout in seconds.")

    rep = sub.add_parser("replay", help="Replay a recorded cassette against a target MCP server.")
    rep.add_argument("cassette", help="Path to recorded cassette JSON file.")
    rep.add_argument("--out", help="New directory to write report.json/md/html and vcr-card.svg.")
    rep.add_argument(
        "--max-token-bloat",
        type=float,
        default=25.0,
        help="Maximum allowed tools/list schema token growth percentage (default: 25).",
    )
    rep.add_argument("--timeout", type=float, default=15.0, help="Per-request timeout in seconds.")

    fuz = sub.add_parser("fuzz", help="Fuzz an MCP server's tools/list schemas with adversarial payloads.")
    fuz.add_argument("--out", help="New directory to write report.json/md/html and vcr-card.svg.")
    fuz.add_argument("--timeout", type=float, default=10.0, help="Per-request timeout in seconds.")

    return parser


def _cmd_record(args: argparse.Namespace, server_cmd: list[str]) -> int:
    if not server_cmd:
        print("E_INPUT: Missing server command after '--'.", file=sys.stderr)
        return 2
    out_path = Path(args.out)
    if out_path.exists() and out_path.is_dir():
        print(f"E_OUTPUT_EXISTS: --out points to an existing directory: {out_path}", file=sys.stderr)
        return 2

    if args.script:
        script_path = Path(args.script)
        if not script_path.is_file():
            print(f"E_INPUT: Script file not found: {script_path}", file=sys.stderr)
            return 2
        try:
            cassette = record_scripted(server_cmd, script_path, out_path, timeout=args.timeout)
        except (McpTransportError, ValueError, OSError) as exc:
            print(f"E_RECORD_FAILED: {exc}", file=sys.stderr)
            return 2
    else:
        try:
            cassette = run_stdio_proxy(server_cmd, out_path)
        except OSError as exc:
            print(f"E_RECORD_FAILED: {exc}", file=sys.stderr)
            return 2

    budget = cassette.get("token_budget") or {}
    print(
        f"[mcp-vcr record] Wrote {out_path} "
        f"(frames={len(cassette.get('frames', []))}, "
        f"tools={budget.get('tool_count', 0)}, "
        f"schema_tokens={budget.get('total_tokens', 0)}, "
        f"redactions={cassette.get('redactions_applied', 0)})"
    )
    return 0


def _cmd_replay(args: argparse.Namespace, server_cmd: list[str]) -> int:
    if not server_cmd:
        print("E_INPUT: Missing server command after '--'.", file=sys.stderr)
        return 2
    cassette_path = Path(args.cassette)
    if not cassette_path.is_file():
        print(f"E_INPUT: Cassette file not found: {cassette_path}", file=sys.stderr)
        return 2

    out_dir = Path(args.out) if args.out else None
    if out_dir is not None and out_dir.exists():
        print(f"E_OUTPUT_EXISTS: Output path already exists: {out_dir}", file=sys.stderr)
        return 2

    try:
        cassette = json.loads(cassette_path.read_text(encoding="utf-8"))
    except (ValueError, OSError) as exc:
        print(f"E_INPUT: Invalid cassette JSON: {exc}", file=sys.stderr)
        return 2

    recorded_tools: list[dict[str, Any]] = cassette.get("tools") or []
    frames: list[dict[str, Any]] = cassette.get("frames") or []
    call_frames = [f for f in frames if f.get("method") == "tools/call"]

    findings: list[dict[str, Any]] = []
    current_tools: list[dict[str, Any]] = []
    budget_diff: dict[str, Any] = {}
    calls_replayed = 0

    try:
        with StdioMcpClient(server_cmd, timeout=args.timeout) as client:
            client.initialize()
            list_resp = client.list_tools()
            current_tools = (list_resp.get("result") or {}).get("tools") or []
            schema_findings, budget_diff = compare_tools_schema(
                recorded_tools,
                current_tools,
                max_token_bloat_pct=args.max_token_bloat,
            )
            findings.extend(schema_findings)

            for frame in call_frames:
                params = (frame.get("request") or {}).get("params") or {}
                tool_name = params.get("name", "")
                arguments = params.get("arguments") or {}
                recorded_resp = frame.get("response") or {}
                calls_replayed += 1
                current_resp = client.call_tool(tool_name, arguments)
                findings.extend(
                    compare_call_response(tool_name, arguments, recorded_resp, current_resp)
                )
    except McpTransportError as exc:
        findings.append(
            {
                "code": "E_SERVER_ERROR",
                "severity": "HIGH",
                "status": "FAIL",
                "tool": "<transport>",
                "message": str(exc),
                "details": {"kind": exc.kind, "stderr_tail": exc.stderr_tail[:500]},
            }
        )

    verdict = "PASS" if not findings else "FAIL"
    summary = {
        "cassette": str(cassette_path),
        "calls_replayed": calls_replayed,
        "tools_recorded": len(recorded_tools),
        "tools_current": len(current_tools),
        "llm_tokens_used": 0,
    }
    token_budget = budget_diff or compute_tools_token_budget(current_tools)

    if out_dir is not None:
        try:
            write_report_bundle(
                out_dir,
                command="replay",
                target=" ".join(server_cmd),
                verdict=verdict,
                findings=findings,
                summary=summary,
                token_budget=token_budget,
            )
        except OutputExistsError as exc:
            print(str(exc), file=sys.stderr)
            return 2

    print(
        f"[mcp-vcr replay] {verdict} "
        f"(calls={calls_replayed}, findings={len(findings)}, "
        f"schema_tokens={token_budget.get('current_tokens', token_budget.get('total_tokens', 0))}, "
        f"llm_tokens=0)"
    )
    for f in findings:
        print(f"  - [{f['code']}] {f['message']}")
    return 0 if verdict == "PASS" else 1


def _cmd_fuzz(args: argparse.Namespace, server_cmd: list[str]) -> int:
    if not server_cmd:
        print("E_INPUT: Missing server command after '--'.", file=sys.stderr)
        return 2
    out_dir = Path(args.out) if args.out else None
    if out_dir is not None and out_dir.exists():
        print(f"E_OUTPUT_EXISTS: Output path already exists: {out_dir}", file=sys.stderr)
        return 2

    result = fuzz_server(server_cmd, timeout=args.timeout)
    findings = result["findings"]
    verdict = "PASS" if not findings else "FAIL"
    summary = {
        "tools_tested": result["tools_tested"],
        "cases_run": result["cases_run"],
        "llm_tokens_used": 0,
    }
    token_budget = result["token_budget"]

    if out_dir is not None:
        try:
            write_report_bundle(
                out_dir,
                command="fuzz",
                target=" ".join(server_cmd),
                verdict=verdict,
                findings=findings,
                summary=summary,
                token_budget=token_budget,
            )
        except OutputExistsError as exc:
            print(str(exc), file=sys.stderr)
            return 2

    print(
        f"[mcp-vcr fuzz] {verdict} "
        f"(tools={result['tools_tested']}, cases={result['cases_run']}, findings={len(findings)})"
    )
    for f in findings:
        print(f"  - [{f['code']}] {f['message']}")
    return 0 if verdict == "PASS" else 1


def main(argv: list[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    cli_args, server_cmd = _split_server_cmd(raw_argv)
    parser = _build_parser()
    args = parser.parse_args(cli_args)

    if args.subcommand == "record":
        return _cmd_record(args, server_cmd)
    if args.subcommand == "replay":
        return _cmd_replay(args, server_cmd)
    if args.subcommand == "fuzz":
        return _cmd_fuzz(args, server_cmd)
    parser.print_help()
    return 2
