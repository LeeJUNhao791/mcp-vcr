"""Hardened 30-line MCP server that passes MCP-VCR replay & adversarial fuzzing."""
import json, re, sys

SAFE_NAME = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
TOOLS = [
    {"name": "read_note", "description": "Read a workspace note.", "inputSchema": {"type": "object", "properties": {"note_name": {"type": "string"}}, "required": ["note_name"]}},
    {"name": "sum_numbers", "description": "Add two integers.", "inputSchema": {"type": "object", "properties": {"a": {"type": "integer"}, "b": {"type": "integer"}}, "required": ["a", "b"]}},
]

for line in sys.stdin:
    req = json.loads(line)
    mid, method, params = req.get("id"), req.get("method"), req.get("params") or {}
    if method == "initialize":
        res = {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}}, "serverInfo": {"name": "hardened-mcp", "version": "0.1"}}
    elif method == "tools/list":
        res = {"tools": TOOLS}
    elif method == "tools/call":
        tool, args = params.get("name"), params.get("arguments") or {}
        if tool == "read_note":
            name = args.get("note_name")
            if not isinstance(name, str) or ".." in name or not SAFE_NAME.match(name):
                res = {"isError": True, "content": [{"type": "text", "text": "Invalid note_name"}]}
            else:
                res = {"isError": False, "content": [{"type": "text", "text": json.dumps({"note": name, "ok": True})}]}
        elif tool == "sum_numbers":
            a, b = args.get("a"), args.get("b")
            ok = isinstance(a, int) and not isinstance(a, bool) and isinstance(b, int) and not isinstance(b, bool)
            res = {"isError": not ok, "content": [{"type": "text", "text": json.dumps({"sum": a + b}) if ok else "Invalid integers"}]}
        else:
            res = {"isError": True, "content": [{"type": "text", "text": "Unknown tool"}]}
    else:
        continue
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": res}) + "\n")
    sys.stdout.flush()
