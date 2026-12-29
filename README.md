# PromptCacheGW

[![CI](https://github.com/3090568928-hub/PromptCacheGW/actions/workflows/ci.yml/badge.svg)](https://github.com/3090568928-hub/PromptCacheGW/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![Dependencies](https://img.shields.io/badge/deps-stdlib%20only-34d399)
![License](https://img.shields.io/badge/license-MIT-slate)

**Repository:** <https://github.com/3090568928-hub/PromptCacheGW>

零外部依赖（纯 Python 标准库）、仅绑定回环（`127.0.0.1`）的按需本地 OpenAI / Anthropic 兼容透明缓存、工具输出熵压缩与 Prompt Cache 前缀断链诊断网关。

A zero-dependency, loopback-only, on-demand local proxy and audit toolkit providing deterministic SQLite response caching, error-preserving tool-output compression, and exact byte-level Prompt Cache prefix-break diagnostics for OpenAI and Anthropic APIs.

---

## Gateway Data Flow & Prefix-Break Diagnostics / 网关数据流与前缀断链诊断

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

---

## Features / 核心特性

- **Zero external dependencies**: Python 3.10+ stdlib only (`http.server`, `sqlite3`, `urllib`, `hashlib`).
- **Entropy compression with error fidelity**: removes ANSI escapes, `\r` progress overwrite noise, and repeated lines; keeps head, tail, and critical `ERROR`/`FAIL`/`Traceback` lines (~76% savings on noisy benchmark logs).
- **Exact KV-Cache prefix diagnostics**: compares overlapping canonical prefixes only (append-only new turns never false-positive); flags `timestamp_in_prefix`, `uuid_in_prefix`, `system_prompt_mutation`, `tools_schema_mutation`, and `message_history_mutation`.
- **Zero-secret SQLite persistence**: upstream `Authorization` / `x-api-key` headers are forwarded strictly in memory and redacted before any DB write or audit output.
- **Offline transcript audit**: read-only `analyze-logs` simulates compression savings across JSONL transcripts and outputs a self-contained dark slate-blue HTML report (zero CDNs, XSS-safe).

---

## Quick Start / 快速开始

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

---

## Testing / 离线测试

```bash
python -B -m compileall -q prompt_cache_gw.py tests
python -B -m unittest discover -s tests -v
```

`tests/test_privacy.py` scans the repository using generic structural patterns (Windows default hostnames, RFC1918 IPv4 literals, concrete user-profile paths, non-example emails) and supports runtime extensions via `PROMPTCACHEGW_PRIVACY_DENYLIST` or a git-ignored `.privacy-denylist` file.

---

## License

[MIT](LICENSE)
