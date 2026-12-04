# Contributing to MCP-VCR

Thank you for your interest in contributing to **MCP-VCR**!

## Core Principles

1. **Zero Pip Dependencies**: `mcp_vcr/` and `tests/` must use only the Python 3.11+ standard library.
2. **Deterministic & Safe**: Never invoke external LLMs, never execute untrusted server code outside stdio JSON-RPC 2.0, and always fail closed on existing `--out` paths (`E_OUTPUT_EXISTS`).
3. **Cross-Platform**: All code and tests must pass on both Linux (Ubuntu) and Windows.

## Development Setup

```bash
git clone https://github.com/LeeJUNhao791/mcp-vcr.git
cd mcp-vcr
python -B -m unittest discover -s tests -v
```

## Pull Request Checklist

- Add or update `unittest` coverage in `tests/` for any new behavior or bug fix.
- Ensure `python -B -m unittest discover -s tests -v` passes with zero warnings.
- Update `README.md` / `README.zh-CN.md` if CLI flags or report formats change.
