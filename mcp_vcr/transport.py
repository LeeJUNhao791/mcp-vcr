"""Stdio JSON-RPC 2.0 client and transparent recording proxy for MCP-VCR."""

from __future__ import annotations

from collections import deque
from datetime import datetime, timezone
import json
from pathlib import Path
import queue
import subprocess
import sys
import threading
import time
from typing import Any

from . import __version__
from .redact import redact_value
from .schema import compute_tools_token_budget

CASSETTE_SCHEMA_VERSION = "1.0"
PROTOCOL_VERSION = "2024-11-05"


class McpTransportError(RuntimeError):
    """Raised when the target MCP server crashes, times out, or speaks invalid JSON-RPC."""

    def __init__(self, message: str, *, kind: str = "transport", stderr_tail: str = "") -> None:
        super().__init__(message)
        self.kind = kind
        self.stderr_tail = stderr_tail


class StdioMcpClient:
    """Minimal zero-dependency stdio JSON-RPC 2.0 client for MCP servers."""

    def __init__(self, server_cmd: list[str], *, timeout: float = 15.0) -> None:
        if not server_cmd:
            raise ValueError("server_cmd must not be empty")
        self.server_cmd = list(server_cmd)
        self.timeout = timeout
        self._next_id = 1
        self._stdout_queue: queue.Queue[bytes | None] = queue.Queue()
        self._stderr_lines: deque[str] = deque(maxlen=100)
        self._proc: subprocess.Popen[bytes] | None = None
        self._pending: dict[Any, dict[str, Any]] = {}

    def start(self) -> None:
        try:
            self._proc = subprocess.Popen(
                self.server_cmd,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
        except OSError as exc:
            raise McpTransportError(f"Failed to launch server {self.server_cmd}: {exc}", kind="spawn") from exc

        t_out = threading.Thread(target=self._read_stdout, daemon=True)
        t_err = threading.Thread(target=self._read_stderr, daemon=True)
        t_out.start()
        t_err.start()

    def _read_stdout(self) -> None:
        assert self._proc is not None and self._proc.stdout is not None
        try:
            for line in self._proc.stdout:
                self._stdout_queue.put(line)
        finally:
            self._stdout_queue.put(None)

    def _read_stderr(self) -> None:
        assert self._proc is not None and self._proc.stderr is not None
        for raw in self._proc.stderr:
            self._stderr_lines.append(raw.decode("utf-8", errors="replace").rstrip("\r\n"))

    def stderr_tail(self) -> str:
        return "\n".join(self._stderr_lines)

    def is_alive(self) -> bool:
        return self._proc is not None and self._proc.poll() is None

    def send_notification(self, method: str, params: dict[str, Any] | None = None) -> None:
        if self._proc is None or self._proc.stdin is None or not self.is_alive():
            raise McpTransportError(
                "Server process is not running.",
                kind="crash",
                stderr_tail=self.stderr_tail(),
            )
        msg: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            msg["params"] = params
        payload = (json.dumps(msg, separators=(",", ":")) + "\n").encode("utf-8")
        try:
            self._proc.stdin.write(payload)
            self._proc.stdin.flush()
        except OSError as exc:
            raise McpTransportError(
                f"Failed writing notification '{method}': {exc}",
                kind="crash",
                stderr_tail=self.stderr_tail(),
            ) from exc

    def request(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        *,
        timeout: float | None = None,
    ) -> dict[str, Any]:
        if self._proc is None or self._proc.stdin is None or not self.is_alive():
            raise McpTransportError(
                f"Server process exited before '{method}' (code={self._proc.poll() if self._proc else None}).",
                kind="crash",
                stderr_tail=self.stderr_tail(),
            )
        req_id = self._next_id
        self._next_id += 1
        msg: dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
        if params is not None:
            msg["params"] = params
        payload = (json.dumps(msg, separators=(",", ":")) + "\n").encode("utf-8")
        try:
            self._proc.stdin.write(payload)
            self._proc.stdin.flush()
        except OSError as exc:
            raise McpTransportError(
                f"Broken pipe sending '{method}': {exc}",
                kind="crash",
                stderr_tail=self.stderr_tail(),
            ) from exc

        effective_timeout = self.timeout if timeout is None else timeout
        deadline = time.monotonic() + effective_timeout
        while True:
            if req_id in self._pending:
                return self._pending.pop(req_id)
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise McpTransportError(
                    f"Timed out after {effective_timeout:.1f}s waiting for '{method}' response.",
                    kind="timeout",
                    stderr_tail=self.stderr_tail(),
                )
            try:
                raw = self._stdout_queue.get(timeout=remaining)
            except queue.Empty as exc:
                raise McpTransportError(
                    f"Timed out after {effective_timeout:.1f}s waiting for '{method}' response.",
                    kind="timeout",
                    stderr_tail=self.stderr_tail(),
                ) from exc

            if raw is None:
                rc = self._proc.poll()
                raise McpTransportError(
                    f"Server closed stdout unexpectedly during '{method}' (exit_code={rc}).",
                    kind="crash",
                    stderr_tail=self.stderr_tail(),
                )
            line = raw.decode("utf-8", errors="replace").strip()
            if not line:
                continue
            try:
                resp = json.loads(line)
            except ValueError:
                # Ignore stray non-JSON stdout noise or fail? In strict MCP stdio, non-JSON is a protocol error,
                # but some servers print banners; skip non-JSON lines unless they look fatal.
                continue
            if not isinstance(resp, dict):
                continue
            resp_id = resp.get("id")
            if resp_id is None:
                # Server-initiated notification; ignore in client
                continue
            if resp_id == req_id:
                return resp
            self._pending[resp_id] = resp

    def initialize(self) -> dict[str, Any]:
        resp = self.request(
            "initialize",
            {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "mcp-vcr", "version": __version__},
            },
        )
        self.send_notification("notifications/initialized", {})
        return resp

    def list_tools(self) -> dict[str, Any]:
        return self.request("tools/list", {})

    def call_tool(
        self,
        name: str,
        arguments: dict[str, Any] | None = None,
        *,
        timeout: float | None = None,
    ) -> dict[str, Any]:
        return self.request(
            "tools/call",
            {"name": name, "arguments": arguments if arguments is not None else {}},
            timeout=timeout,
        )

    def close(self) -> None:
        if self._proc is None:
            return
        try:
            if self._proc.stdin:
                self._proc.stdin.close()
        except OSError:
            pass
        try:
            self._proc.wait(timeout=2.0)
        except subprocess.TimeoutExpired:
            self._proc.kill()
            self._proc.wait(timeout=2.0)
        for pipe in (self._proc.stdout, self._proc.stderr):
            if pipe is not None:
                try:
                    pipe.close()
                except OSError:
                    pass

    def __enter__(self) -> StdioMcpClient:
        self.start()
        return self

    def __exit__(self, *_args: Any) -> None:
        self.close()


def _build_cassette(
    server_cmd: list[str],
    frames: list[dict[str, Any]],
    tools_list: list[dict[str, Any]],
    mode: str,
) -> tuple[dict[str, Any], int]:
    redacted_frames, redaction_count = redact_value(frames)
    redacted_tools, tool_redactions = redact_value(tools_list)
    total_redactions = redaction_count + tool_redactions
    token_budget = compute_tools_token_budget(redacted_tools)
    cassette = {
        "schema_version": CASSETTE_SCHEMA_VERSION,
        "recorded_at": datetime.now(timezone.utc).isoformat(),
        "mode": mode,
        "server_cmd": server_cmd,
        "redactions_applied": total_redactions,
        "token_budget": token_budget,
        "tools": redacted_tools,
        "frames": redacted_frames,
    }
    return cassette, total_redactions


def record_scripted(
    server_cmd: list[str],
    script_path: Path,
    out_cassette: Path,
    *,
    timeout: float = 15.0,
) -> dict[str, Any]:
    """Record deterministic initialize, tools/list, and scripted tools/call frames."""
    raw_script = json.loads(script_path.read_text(encoding="utf-8"))
    if isinstance(raw_script, dict):
        calls = raw_script.get("calls", [])
    elif isinstance(raw_script, list):
        calls = raw_script
    else:
        raise ValueError("Script JSON must be a list of tool calls or an object with a 'calls' list.")

    frames: list[dict[str, Any]] = []
    tools_list: list[dict[str, Any]] = []

    with StdioMcpClient(server_cmd, timeout=timeout) as client:
        init_req = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "mcp-vcr", "version": __version__},
            },
        }
        init_resp = client.initialize()
        frames.append({"method": "initialize", "request": init_req, "response": init_resp})

        list_req = {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}
        list_resp = client.list_tools()
        tools_list = (list_resp.get("result") or {}).get("tools") or []
        frames.append({"method": "tools/list", "request": list_req, "response": list_resp})

        for idx, entry in enumerate(calls, start=3):
            if not isinstance(entry, dict) or not isinstance(entry.get("name"), str):
                raise ValueError(f"Invalid call entry at index {idx - 3}: expected {{'name': ..., 'arguments': ...}}")
            name = entry["name"]
            arguments = entry.get("arguments") or {}
            call_req = {
                "jsonrpc": "2.0",
                "id": idx,
                "method": "tools/call",
                "params": {"name": name, "arguments": arguments},
            }
            call_resp = client.call_tool(name, arguments)
            frames.append({"method": "tools/call", "request": call_req, "response": call_resp})

    cassette, _ = _build_cassette(server_cmd, frames, tools_list, mode="script")
    out_cassette.parent.mkdir(parents=True, exist_ok=True)
    out_cassette.write_text(json.dumps(cassette, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return cassette


def run_stdio_proxy(server_cmd: list[str], out_cassette: Path) -> dict[str, Any]:
    """Transparent stdio JSON-RPC 2.0 proxy that records initialize, tools/list, and tools/call."""
    proc = subprocess.Popen(
        server_cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=sys.stderr,
    )
    assert proc.stdin is not None and proc.stdout is not None

    pending_requests: dict[Any, dict[str, Any]] = {}
    frames: list[dict[str, Any]] = []
    tools_list: list[dict[str, Any]] = []
    lock = threading.Lock()
    recorded_methods = {"initialize", "tools/list", "tools/call"}

    def forward_stdin() -> None:
        try:
            while True:
                line = sys.stdin.buffer.readline()
                if not line:
                    break
                text = line.decode("utf-8", errors="replace").strip()
                if text:
                    try:
                        msg = json.loads(text)
                        if isinstance(msg, dict) and "id" in msg and msg.get("method") in recorded_methods:
                            with lock:
                                pending_requests[msg["id"]] = msg
                    except ValueError:
                        pass
                proc.stdin.write(line)
                proc.stdin.flush()
        finally:
            try:
                proc.stdin.close()
            except OSError:
                pass

    def forward_stdout() -> None:
        nonlocal tools_list
        while True:
            line = proc.stdout.readline()
            if not line:
                break
            text = line.decode("utf-8", errors="replace").strip()
            if text:
                try:
                    msg = json.loads(text)
                    if isinstance(msg, dict) and "id" in msg:
                        with lock:
                            req = pending_requests.pop(msg["id"], None)
                        if req is not None:
                            method = req.get("method", "")
                            frames.append({"method": method, "request": req, "response": msg})
                            if method == "tools/list":
                                tools_list = (msg.get("result") or {}).get("tools") or []
                except ValueError:
                    pass
            sys.stdout.buffer.write(line)
            sys.stdout.buffer.flush()

    t_in = threading.Thread(target=forward_stdin, daemon=True)
    t_out = threading.Thread(target=forward_stdout, daemon=True)
    t_in.start()
    t_out.start()
    t_in.join()
    t_out.join()
    proc.wait()

    cassette, _ = _build_cassette(server_cmd, frames, tools_list, mode="proxy")
    out_cassette.parent.mkdir(parents=True, exist_ok=True)
    out_cassette.write_text(json.dumps(cassette, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return cassette
