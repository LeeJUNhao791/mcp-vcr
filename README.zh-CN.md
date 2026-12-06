<div align="center">

# MCP-VCR

[English](README.md) | **简体中文**

[![CI](https://img.shields.io/github/actions/workflow/status/LeeJUNhao791/mcp-vcr/ci.yml?branch=main&label=CI)](https://github.com/LeeJUNhao791/mcp-vcr/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/LeeJUNhao791/mcp-vcr?include_prereleases&label=Release)](https://github.com/LeeJUNhao791/mcp-vcr/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**面向 MCP Server 的 `vcrpy` + 安全模糊测试器：录制一次真实 Agent 工具调用，在 CI 中零 LLM Token 确定性回放，并在上线前拦截 Schema 漂移与路径泄漏漏洞。**

*纯 Python 3.11+ 标准库 &middot; 零第三方 `pip` 依赖 &middot; 跨平台（Linux / macOS / Windows）*

![MCP-VCR：实际离线录制、加固示例回放 PASS、缺陷示例回放 FAIL](docs/assets/mcp-vcr-terminal-demo.gif)

15 秒**终端日志渲染动画（terminal transcript rendering）**：来自仓库内离线示例的实际 CLI 执行，不是屏幕录制，也不代表真实 Agent 或业务会话。[命令日志](docs/assets/mcp-vcr-terminal-transcript.txt) · [媒体清单与固定源码](docs/assets/mcp-vcr-terminal-demo.manifest.json)

</div>

---

## 为什么选择 MCP-VCR？

在 CI 中使用真实 LLM 测试 Model Context Protocol (MCP) 服务器既慢又贵且结果不稳定；同时，微小的 Schema 改动或缺失的输入校验都可能静默破坏调用方契约，甚至泄漏宿主机绝对路径（`C:\Users\...`、`/home/...`）。

**MCP-VCR** 通过单一零依赖 CLI 解决上述问题：

1. **`record`** — 作为透明的 stdio JSON-RPC 2.0 代理录制真实会话（或通过 `--script` 离线确定性录制）。自动脱敏宿主机用户路径（`C:\Users\*`、`/Users/*`、`/home/*`）与常见密钥前缀（`ghp_`、`github_pat_`、`sk-`、`AKIA`、`AIza`），并计算 `tools/list` Schema Token 预算。
2. **`replay`** — 在 CI 中以 **0 LLM Token** 确定性回放录制的 `tools/call` 请求。自动检测破坏性 `tools/list` 变更（工具删除、参数删除/重命名、新增必填参数、类型变更、Token 膨胀）以及 `tools/call` 契约漂移。
3. **`fuzz`** — 自动解析 `tools/list` JSON Schema，向每个参数注入对抗性载荷（路径穿越、宿主机绝对路径、双向/零宽 Unicode、NUL 字节、超长字符串、类型不匹配），精准捕获服务崩溃、超时、未捕获堆栈及路径泄漏。

---

## 15 秒离线体验（无需 API Key）

```bash
git clone https://github.com/LeeJUNhao791/mcp-vcr.git
cd mcp-vcr

# 1. 基于 hardened_mcp.py 录制确定性磁带
python -B -m mcp_vcr record --out cassette.json --script examples/sample-calls.json -- python -B examples/hardened_mcp.py

# 2. 对 hardened_mcp.py 回放 -> PASS（退出码 0）
python -B -m mcp_vcr replay cassette.json --out rep-pass -- python -B examples/hardened_mcp.py

# 3. 对 buggy_mcp.py 回放 -> FAIL（退出码 1：E_TOOL_REMOVED / E_NEW_REQUIRED_PARAM / E_CALL_KEY_REMOVED）
python -B -m mcp_vcr replay cassette.json --out rep-fail -- python -B examples/buggy_mcp.py

# 4. 对 buggy_mcp.py 执行安全 Fuzz -> FAIL（退出码 1：E_PATH_LEAK / E_SERVER_CRASH）
python -B -m mcp_vcr fuzz --out fuzz-fail -- python -B examples/buggy_mcp.py
```

---

## 严格报告输出（`--out <new_dir>`）

为避免 CI 中误覆盖已有结果，`--out <new_dir>` 严格拒绝已存在的目录或文件（返回 `E_OUTPUT_EXISTS`，退出码 `2`）。新建目录后会生成 4 个产物：

- `report.json` — 结构化机器可读报告
- `report.md` — 适用于 PR 评论的 Markdown 摘要
- `report.html` — 零脚本、CSP 加固（`default-src 'none'`）的离线 HTML 报告
- `vcr-card.svg` — 高对比度 SVG 状态卡片

---

## 运行测试

```bash
python -B -m unittest discover -s tests -v
```

## 开源协议

[MIT](LICENSE)
