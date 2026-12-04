---
name: mcp-vcr
description: Record live MCP tool calls once, replay deterministically in CI with zero LLM tokens, and fuzz MCP server schemas for crashes and path-leak bugs.
---

# MCP-VCR Agent Skill

Use `mcp-vcr` whenever you build, modify, or audit a stdio MCP server and want deterministic regression testing + security fuzzing without spending LLM tokens.

## Quick Commands

### 1. Record a cassette (scripted offline mode)
```bash
python -B -m mcp_vcr record --out cassette.json --script examples/sample-calls.json -- python -B server.py
```

### 2. Record a cassette (transparent stdio proxy)
Wrap your MCP server command in your host config with:
```bash
python -B -m mcp_vcr record --out cassette.json -- <server_cmd...>
```
Host user paths (`C:\Users\*`, `/Users/*`, `/home/*`) and secret prefixes (`ghp_`, `github_pat_`, `sk-`, `AKIA`, `AIza`) are automatically redacted.

### 3. Replay in CI (zero LLM tokens)
```bash
python -B -m mcp_vcr replay cassette.json --out report-replay -- <server_cmd...>
```
- Exit `0`: `PASS`
- Exit `1`: `FAIL` (breaking schema drift, token bloat, or `tools/call` contract drift)
- Exit `2`: input/output error (including `E_OUTPUT_EXISTS` if `--out` already exists)

### 4. Adversarial schema fuzzing
```bash
python -B -m mcp_vcr fuzz --out report-fuzz -- <server_cmd...>
```
Injects path traversal, host absolute paths, bidi/zero-width Unicode, NUL bytes, oversized strings, and type mismatches into every tool parameter. Flags crashes, timeouts, unhandled tracebacks, and leaked host paths.
