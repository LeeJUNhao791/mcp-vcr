# Changelog

All notable changes to **MCP-VCR** will be documented in this file.

## [0.1.0] - 2026-12-28

First stable SemVer release promoted from `v0.1.0-preview.2` (incorporating the PEP 440 packaging fix from commit `283ba77`).

### Changed
- Promoted package and runtime version to stable `0.1.0` across `pyproject.toml` (updating `0.1.0rc2` -> `0.1.0` and Trove classifier to `Development Status :: 4 - Beta`), `mcp_vcr/__init__.py`, and CLI `--version` (`mcp-vcr 0.1.0`).
- Updated `SECURITY.md` supported version line to `0.1.x`.
- Updated `README.md` and `README.zh-CN.md` release badges to target `/releases/latest`, added a stable `v0.1.0` release note, and expanded `README.zh-CN.md` (including the full CLI reference table and installation/testing instructions) to exact line-for-line parity with `README.md`.
- Added an end-to-end CLI `--version` test in `tests/test_cli_e2e.py`.

### Verification
- Verified offline via `python -B -m unittest discover -s tests -v` and offline `record`/`replay`/`fuzz` checks against `examples/hardened_mcp.py` and `examples/buggy_mcp.py`; no live external LLM APIs or third-party production MCP servers were invoked during release verification.

## [v0.1.0-preview.2] - 2026-12-15

- Replace a local username in a source comment with a generic placeholder. Earlier archives and Git history remain unchanged.
- Include the offline terminal demo, its transcript and the media manifest.

## [v0.1.0-preview.1] - 2026-12-04

### Added
- Pure Python 3.11+ standard-library CLI (`mcp-vcr` / `python -m mcp_vcr`) with zero pip dependencies.
- `mcp-vcr record`: Transparent stdio JSON-RPC 2.0 proxy and deterministic `--script` offline recording mode with automatic host-path (`C:\Users\*`, `/Users/*`, `/home/*`) and secret-prefix (`ghp_`, `github_pat_`, `sk-`, `AKIA`, `AIza`) redaction plus `tools/list` schema token budget estimation.
- `mcp-vcr replay`: Zero-LLM-token deterministic replay in CI detecting `tools/list` breaking schema changes (`E_TOOL_REMOVED`, `E_PARAM_REMOVED`, `E_PARAM_TYPE_CHANGED`, `E_NEW_REQUIRED_PARAM`, `W_TOKEN_BLOAT`) and `tools/call` contract drift.
- `mcp-vcr fuzz`: MSB-style adversarial JSON Schema fuzzer injecting path traversal, host absolute paths, bidi/zero-width Unicode, NUL bytes, oversized strings, and type mismatches, flagging crashes, timeouts, unhandled tracebacks, and leaked host paths.
- Strict `--out <new_dir>` report bundle (`E_OUTPUT_EXISTS` exit `2`) emitting `report.json`, `report.md`, zero-script CSP-hardened `report.html`, and `vcr-card.svg`.
- 15-second offline demo (`examples/buggy_mcp.py`, `examples/hardened_mcp.py`, `examples/sample-calls.json`) and `skills/mcp-vcr/SKILL.md`.
