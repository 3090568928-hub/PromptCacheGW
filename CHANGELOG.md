# Changelog

## 1.0.0 - 2026-12-29

### Added
- **Tool-Output Entropy Compressor (`compress_tool_output`)**: strips ANSI CSI/OSC sequences and `\r` progress-bar frames, collapses consecutive identical lines (`[×N identical lines collapsed]`), and performs error-preserving structural truncation (keeping head, tail, and critical `ERROR`/`FAIL`/`Traceback` lines).
- **Prompt Cache Prefix-Break Diagnostician (`canonicalize_request` / `diagnose_prefix_break`)**: canonicalizes JSON keys, tool order, and harmless trailing whitespace; pinpoints the exact first byte divergence across overlapping prefixes (timestamps, UUIDs, system/tool/history mutations) and estimates lost cached tokens.
- **Loopback-Only SQLite Cache Gateway (`PromptCacheGatewayServer`)**: supports OpenAI (`/v1/chat/completions`) and Anthropic (`/v1/messages`) routes, serving deterministic (`temperature <= 0.1`, non-streaming) cache hits instantly (`X-Local-Cache: HIT`), forwarding upstream credentials strictly in memory (zero DB secret persistence), and exposing `/health` and token-guarded `/stats`.
- **Offline Transcript Auditor (`analyze-logs`) & Benchmark (`bench`)**: read-only `transcript.jsonl` analysis generating self-contained dark slate-blue HTML and redacted JSON reports.
- **Cross-Platform CI** (`ubuntu-latest` + `windows-latest`, Python 3.12), UTF-8 stdout safeguard, 18 offline unit/integration tests, and 4 generic structural privacy tests.
