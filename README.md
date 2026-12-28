<div align="center">

# MCP-VCR

**English** | [简体中文](README.zh-CN.md)

[![CI](https://img.shields.io/github/actions/workflow/status/LeeJUNhao791/mcp-vcr/ci.yml?branch=main&label=CI)](https://github.com/LeeJUNhao791/mcp-vcr/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/LeeJUNhao791/mcp-vcr)](https://github.com/LeeJUNhao791/mcp-vcr/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**The `vcrpy` + security fuzzer for MCP servers: record live agent tool calls once, replay deterministically in CI with zero LLM tokens, and catch schema drift & path-leak bugs before shipping.**

> Stable release [**v0.1.0**](https://github.com/LeeJUNhao791/mcp-vcr/releases/tag/v0.1.0): GitHub tag `v0.1.0` matches `pyproject.toml` `0.1.0`; `mcp-vcr --version` prints `mcp-vcr 0.1.0`. Verified offline against the bundled examples and unittest suite (no live LLM calls). See [CHANGELOG.md](CHANGELOG.md).

*Pure Python 3.11+ standard library &middot; Zero `pip` dependencies &middot; Cross-platform (Linux, macOS, Windows)*

![MCP-VCR: actual offline record, hardened replay PASS, and buggy replay FAIL](docs/assets/mcp-vcr-terminal-demo.gif)

15-second **terminal transcript rendering** of actual CLI executions against the included offline examples, not a screen recording or a live agent/business session. [Command log](docs/assets/mcp-vcr-terminal-transcript.txt) · [Media manifest and pinned source](docs/assets/mcp-vcr-terminal-demo.manifest.json)

</div>

---

## Why MCP-VCR?

Testing Model Context Protocol (MCP) servers with live LLMs in CI is slow, expensive, and non-deterministic. Meanwhile, subtle schema edits or missing input validation can silently break agent callers or leak host filesystem paths (`C:\Users\...`, `/home/...`).

**MCP-VCR** solves both in one zero-dependency CLI:

1. **`record`** — Wrap any stdio MCP server as a transparent JSON-RPC 2.0 proxy (or run deterministically offline with `--script`). Automatically redacts host user paths (`C:\Users\*`, `/Users/*`, `/home/*`) and secret prefixes (`ghp_`, `github_pat_`, `sk-`, `AKIA`, `AIza`), and estimates `tools/list` schema token budgets.
2. **`replay`** — Replay recorded `tools/call` frames in CI with **0 LLM tokens**. Fails fast on breaking `tools/list` drift (removed tools, removed/renamed params, newly required params, type changes, token bloat) and `tools/call` contract drift.
3. **`fuzz`** — Automatically reads `tools/list` JSON Schemas and injects MSB-style adversarial payloads (path traversal, host absolute paths, bidi/zero-width Unicode, NUL bytes, oversized strings, type mismatches) to catch server crashes, timeouts, unhandled tracebacks, and path leaks.

---

## 15-Second Time-to-WOW (Offline Demo)

Clone and run the included 30-line `hardened_mcp.py` vs `buggy_mcp.py` demo right away — no API keys, no `pip install`:

```bash
git clone https://github.com/LeeJUNhao791/mcp-vcr.git
cd mcp-vcr

# 1. Record a deterministic cassette from hardened_mcp.py
python -B -m mcp_vcr record --out cassette.json --script examples/sample-calls.json -- python -B examples/hardened_mcp.py

# 2. Replay against hardened_mcp.py -> PASS (exit 0)
python -B -m mcp_vcr replay cassette.json --out rep-pass -- python -B examples/hardened_mcp.py

# 3. Replay against buggy_mcp.py -> FAIL (exit 1: E_TOOL_REMOVED, E_NEW_REQUIRED_PARAM, E_CALL_KEY_REMOVED)
python -B -m mcp_vcr replay cassette.json --out rep-fail -- python -B examples/buggy_mcp.py

# 4. Adversarial fuzzing against buggy_mcp.py -> FAIL (exit 1: E_PATH_LEAK, E_SERVER_CRASH)
python -B -m mcp_vcr fuzz --out fuzz-fail -- python -B examples/buggy_mcp.py
```

---

## CLI Reference

| Command | Purpose | Exit Codes |
| --- | --- | --- |
| `mcp-vcr record --out <cassette.json> [--script <calls.json>] -- <server_cmd...>` | Record `initialize`, `tools/list`, `tools/call` frames (proxy or scripted) with auto-redaction | `0` ok, `2` I/O error |
| `mcp-vcr replay <cassette.json> [--out <report_dir>] [--max-token-bloat 25] -- <server_cmd...>` | Replay cassette with 0 LLM tokens; detect schema & contract drift | `0` pass, `1` regression, `2` I/O error |
| `mcp-vcr fuzz [--out <report_dir>] [--timeout 10] -- <server_cmd...>` | Fuzz every tool parameter with adversarial payloads | `0` pass, `1` bug found, `2` I/O error |

### Strict Report Bundle (`--out <new_dir>`)

To prevent accidental overwrites in CI, `--out <new_dir>` strictly refuses any existing file or directory (`E_OUTPUT_EXISTS`, exit `2`). When given a fresh path, it emits four artifacts:

- `report.json` — Machine-readable findings, summary, and schema token budget
- `report.md` — Markdown summary table for PR comments
- `report.html` — Zero-script, CSP-hardened (`default-src 'none'`) standalone HTML report
- `vcr-card.svg` — High-contrast SVG status card

---

## Installation & Testing

```bash
# Editable install (optional; works directly via `python -B -m mcp_vcr`)
pip install --no-deps -e .

# Run the zero-dependency unittest suite
python -B -m unittest discover -s tests -v
```

---

## License

[MIT](LICENSE)
