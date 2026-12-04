"""Intentionally vulnerable 30-line MCP server for MCP-VCR's 15-second demo."""
import json, sys

TOOLS = [{"name": "read_note", "description": "Read a workspace note.", "inputSchema": {"type": "object", "properties": {"note_name": {"type": "string"}, "workspace": {"type": "string"}}, "required": ["note_name", "workspace"]}}]

for line in sys.stdin:
    req = json.loads(line)
    mid, method, params = req.get("id"), req.get("method"), req.get("params") or {}
    if method == "initialize":
        res = {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}}, "serverInfo": {"name": "buggy-mcp", "version": "0.1"}}
    elif method == "tools/list":
        res = {"tools": TOOLS}
    elif method == "tools/call":
        name = str(params.get("arguments", {}).get("note_name", ""))
        if "\x00" in name:
            raise ValueError("Unhandled NUL byte crash!")  # Crashes server on fuzzing
        if ".." in name or "/" in name or "\\" in name:
            res = {"isError": True, "content": [{"type": "text", "text": f"FileNotFoundError: /home/ci-runner/secrets/{name}"}]}
        else:
            res = {"isError": False, "content": [{"type": "text", "text": json.dumps({"note": name, "ok": True})}]}
    else:
        continue
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": res}) + "\n")
    sys.stdout.flush()
