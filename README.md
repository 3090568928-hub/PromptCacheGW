# 本地 LLM 语义缓存与前缀诊断网关（PromptCacheGW）

> 纯标准库、回环按需运行的 OpenAI / Anthropic 透明缓存与工具输出压缩网关。

[![CI](https://github.com/3090568928-hub/PromptCacheGW/actions/workflows/ci.yml/badge.svg)](https://github.com/3090568928-hub/PromptCacheGW/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-475569)](LICENSE)

## 核心能力

- **保错工具输出熵压缩**：剥离 ANSI 转义序列、`\r` 进度刷新帧与连续重复日志行，完整保留首尾概览及 `ERROR` / `FAIL` / `Traceback` 关键行（基准高噪日志实测压缩约 `76%`）。
- **精确前缀断链诊断**：仅比对重叠的规范化前缀（纯追加新轮次零误报），定位首个字节分歧点并标记 `timestamp_in_prefix`、`uuid_in_prefix`、`system_prompt_mutation`、`tools_schema_mutation` 与 `message_history_mutation`。
- **双协议确定性本地缓存**：兼容 `/v1/chat/completions` 与 `/v1/messages`；对 `temp <= 0.1` 且非流式请求提供 SQLite 零延迟缓存命中（`X-Local-Cache: HIT`）。
- **离线会话日志审计（`analyze-logs`）**：只读模拟 JSONL 聊天日志的压缩收益并生成自包含深蓝灰 HTML 报告。

## 快速开始

仅依赖 Python 3.10+ 标准库（`http.server`、`sqlite3`、`urllib`、`hashlib`）：

```bash
# 查看版本与运行合成压缩基准
python -B prompt_cache_gw.py --version
python -B prompt_cache_gw.py bench --json

# 只读审计 JSONL 会话日志并输出 HTML 报告
python -B prompt_cache_gw.py analyze-logs \
  --path path/to/transcript.jsonl \
  --html state/cache-audit.html --json-out state/cache-audit.json --json

# 启动按需回环缓存网关（--port 0 自动选择空闲端口）
python -B prompt_cache_gw.py serve \
  --upstream https://api.example.com --port 0 --db state/cache.db

# 携管理令牌查询统计信息
curl -H "X-Admin-Token: $PROMPT_CACHE_GW_ADMIN_TOKEN" http://127.0.0.1:<port>/stats
```

## 设计原则与安全边界

- **仅绑定回环、按需启停**：严格绑定 `127.0.0.1`，不修改系统代理设置，默认不常驻。
- **零密钥落盘**：上游 `Authorization` 与 `x-api-key` 请求头仅在内存透传，写入 SQLite 或审计报告前全量脱敏。
- **离线报告与隐私门禁**：HTML 报告无外部 CDN 与远程资源并转义全部动态文本；单测内置隐私结构正则扫描。

---

<details>
<summary>English Documentation</summary>

# PromptCacheGW

**Repository:** <https://github.com/3090568928-hub/PromptCacheGW>

A zero-dependency, loopback-only, on-demand local proxy and audit toolkit providing deterministic SQLite response caching, error-preserving tool-output compression, and exact byte-level Prompt Cache prefix-break diagnostics for OpenAI and Anthropic APIs.

## Gateway Data Flow & Prefix-Break Diagnostics

```mermaid
flowchart LR
    A["Client Request\n/v1/chat/completions or /v1/messages"] --> B["Tool-Output Entropy Compressor\nStrip ANSI & CR / Collapse Dupes\nPreserve ERROR / Traceback"]
    B --> C["Canonicalizer\nSort Keys & Tool Order\nTrim Trailing Whitespace"]
    C --> D["Prefix-Break Diagnostician\nExact First Byte Divergence\nLost KV-Cache Token Estimate"]
    C --> E{"Deterministic?\ntemp <= 0.1 & !stream"}
    E -- "SQLite HIT" --> F["Instant Local Response\nX-Local-Cache: HIT (0 ms)"]
    E -- "MISS / BYPASS" --> G["Upstream Forward\nAuth Header In-Memory Only"]
    G --> H["Redact & Cache JSON\nZero Secrets Persisted"]
    H --> I["Response\nX-Local-Cache: MISS / BYPASS"]
```

## Features

- **Zero external dependencies**: Python 3.10+ stdlib only (`http.server`, `sqlite3`, `urllib`, `hashlib`).
- **Entropy compression with error fidelity**: removes ANSI escapes, `\r` progress overwrite noise, and repeated lines; keeps head, tail, and critical `ERROR`/`FAIL`/`Traceback` lines (~76% savings on noisy benchmark logs).
- **Exact KV-Cache prefix diagnostics**: compares overlapping canonical prefixes only (append-only new turns never false-positive); flags `timestamp_in_prefix`, `uuid_in_prefix`, `system_prompt_mutation`, `tools_schema_mutation`, and `message_history_mutation`.
- **Zero-secret SQLite persistence**: upstream `Authorization` / `x-api-key` headers are forwarded strictly in memory and redacted before any DB write or audit output.
- **Offline transcript audit**: read-only `analyze-logs` simulates compression savings across JSONL transcripts and outputs a self-contained dark slate-blue HTML report (zero CDNs, XSS-safe).

## Quick Start

```bash
# 1. Check version and run synthetic compression benchmark
python -B prompt_cache_gw.py --version
python -B prompt_cache_gw.py bench --json

# 2. Read-only entropy compression audit on JSONL transcript logs
python -B prompt_cache_gw.py analyze-logs \
  --path path/to/transcript.jsonl \
  --html state/cache-audit.html \
  --json-out state/cache-audit.json \
  --json

# 3. Start on-demand loopback-only cache gateway (port=0 picks a free port)
python -B prompt_cache_gw.py serve \
  --upstream https://api.example.com \
  --port 0 \
  --db state/cache.db
```

Query gateway stats with the admin token header:

```bash
curl -H "X-Admin-Token: $PROMPT_CACHE_GW_ADMIN_TOKEN" http://127.0.0.1:<port>/stats
```

## Testing

```bash
python -B -m compileall -q prompt_cache_gw.py tests
python -B -m unittest discover -s tests -v
```

`tests/test_privacy.py` scans the repository using generic structural patterns (Windows default hostnames, RFC1918 IPv4 literals, concrete user-profile paths, non-example emails) and supports runtime extensions via `PROMPTCACHEGW_PRIVACY_DENYLIST` or a git-ignored `.privacy-denylist` file.

## License

[MIT](LICENSE)

</details>
