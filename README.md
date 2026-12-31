# 本地 LLM 缓存与前缀诊断网关（PromptCacheGW）

> 纯 Python 标准库、回环按需运行的 OpenAI / Anthropic 确定性缓存、保错工具输出熵压缩与字节级前缀断链诊断网关。

[![CI](https://github.com/3090568928-hub/PromptCacheGW/actions/workflows/ci.yml/badge.svg)](https://github.com/3090568928-hub/PromptCacheGW/actions/workflows/ci.yml)
[![Release](https://img.shields.io/badge/release-v1.0.1-0284c7)](https://github.com/3090568928-hub/PromptCacheGW/releases/tag/v1.0.1)
[![Python 3.10+ | Zero-Dep Stdlib](https://img.shields.io/badge/python-3.10%2B%20%7C%200%20deps-334155)](#安装与接口速查手册)
[![License: MIT](https://img.shields.io/badge/license-MIT-475569)](LICENSE)

## 项目定位与核心价值

在多轮工具调用（Agent Loop）与自动化评测场景中，大模型调用常面临三类隐性损耗：第一，命令行与测试工具返回的大量 ANSI 颜色转义序列、`\r` 进度条刷新帧及连续重复日志迅速挤占上下文窗口；第二，系统提示词或工具列表中混入动态时间戳、请求 UUID 或字典键序抖动，导致上游 KV-Cache（Prompt Caching）在前缀起始处静默断链失效；第三，低温确定性请求反复穿透至远端接口带来额外往返延迟，而引入重型第三方代理又容易引发 API 密钥落盘或端口暴露风险。

**PromptCacheGW** 仅依赖 Python 3.10+ 标准库（`http.server`、`sqlite3`、`urllib`、`hashlib`、`hmac`），零第三方包依赖。它既可作为按需启动、严格绑定 `127.0.0.1` 的双协议透明网关，也可通过 `analyze-logs` 对本地 JSONL 会话日志执行只读熵压缩审计并输出离线可视化报告。

**目录导航**

- [项目定位与核心价值](#项目定位与核心价值)
- [系统架构与工作流](#系统架构与工作流)
- [核心功能与模块机制](#核心功能与模块机制)
- [安装与接口速查手册](#安装与接口速查手册)
- [设计原则与安全边界](#设计原则与安全边界)
- [项目结构与测试排障](#项目结构与测试排障)
- [开源协议](#开源协议)
- [English Documentation](#english-documentation)

## 系统架构与工作流

```mermaid
flowchart LR
    A["客户端请求 (POST /v1/chat/completions 或 /v1/messages)"] --> B["L7 回环安全护盾 (校验 Host / Origin / Sec-Fetch-Site 与包体上限)"]
    B --> C["保错工具输出熵压缩 (剥离 ANSI 与 CR 帧 / 折叠重复行 / 保留 ERROR 与 Traceback)"]
    C --> D["请求规范化器 Canonicalizer (字典键排序 / tools 稳定排序 / 清理行尾空白)"]
    D --> E["字节级前缀断链诊断器 (仅比对重叠前缀 / 定位首字节分歧 / 写入 prefix_breaks)"]
    D --> F{"满足确定性条件? (temperature <= 0.1 且非 stream)"}
    F -- "命中 SQLite (按凭据哈希隔离)" --> G["本地零延迟返回 (X-Local-Cache: HIT)"]
    F -- "未命中或绕过" --> H["上游安全转发 (禁止 30x 重定向 / 密钥仅内存透传)"]
    H --> I["全量脱敏与落库 (MISS 且 HTTP 200 时清洗密钥后写入 cache_entries)"]
    I --> J["返回客户端响应 (X-Local-Cache: MISS 或 BYPASS)"]
```

## 核心功能与模块机制

### 1. 工具输出四级保错熵压缩管线

网关在转发前自动识别 OpenAI `role: "tool"` 消息及 Anthropic `type: "tool_result"` 内容块（兼容纯字符串与 `text` 数组块），按四级流水线执行无损故障语义的体积压缩（`bench` 合成高噪日志基准实测压缩率约 `76%`）：

| 阶段 | 处理机制 | 默认阈值与保真规则 |
| :--- | :--- | :--- |
| **1. ANSI 序列剥离** | 正则清除全部 CSI / OSC 终端颜色与光标控制转义序列 | 统计 `ansi_stripped` 计数，消除无语义控制字符 |
| **2. 回车进度帧折叠** | 统一 `\r\n` 为 `\n`，对同行内含 `\r` 的进度覆盖帧仅保留最后一帧非空文本并清理行尾空白 | 统计 `cr_frames_stripped`，清除下载/构建进度条刷屏噪声 |
| **3. 连续重复行折叠** | 连续完全相同的行出现次数 `>= 3` 时，折叠为首尾各保留 1 行并在中间插入 `[×N identical lines collapsed]` | 统计 `dup_lines_collapsed`，大幅压缩重试循环与轮询日志 |
| **4. 保错结构化截断** | 当超过 `max_lines=120` 或 `max_chars=6000` 时，保留前 `head_lines=30` 行、后 `tail_lines=25` 行，并额外提取中间最多 `max_critical_lines=60` 条去重关键异常行 | 关键行正则覆盖 `ERROR`、`FAIL`/`FAILED`/`FAILURE`、`CRITICAL`、`EXCEPTION`、`TRACEBACK`、`ASSERTIONERROR`、`FATAL`、`PANIC`、`TIMEOUT`、`WINERROR`；折叠区间标注 `[... N lines omitted ...]`，超长单行兜底保留首尾字符；若压缩未缩减体积且无 ANSI/CR 噪声则原样回退 |

内置混合文本估算器 `estimate_tokens` 按 `ceil(cjk * 1.25 + other / 3.8)` 对中英文与代码混合内容提供确定性 Token 节省估算。

### 2. 请求规范化与五类前缀断链字节级诊断

- **消除伪抖动（`canonicalize_request`）**：递归清理所有字符串的行尾空白，对全部 JSON 字典键按字典序重排，并对 `tools` 数组按工具名称（兼容顶层 `name` 与 OpenAI `function.name`）加规范化 JSON 稳定排序，防止客户端序列化顺序不一致击穿上游 KV-Cache。
- **重叠前缀精确比对（`diagnose_prefix_break`）**：提取规范化后的 `system` + `tools` + `messages[:min(len(prev), len(curr))]` 序列化为紧凑 UTF-8 字节流。**纯追加新对话轮次（`messages` 尾部增长）永远不会误报为断链**；仅当重叠历史前缀发生字节变化时，精确定位首个分歧字节偏移 `byte_offset`，截取脱敏上下文窗口（`[offset-32 : offset+64]`），估算自该偏移起失效的尾部缓存 Token 数（`lost_tokens_est`），并按以下五类根因归类入库：

| 断链根因枚举 (`cause`) | 判定条件 | KV-Cache 失效影响与内置修复建议 (`fix_hint`) |
| :--- | :--- | :--- |
| `timestamp_in_prefix` | 分歧窗口命中 ISO-8601 或日期时间字面量（`YYYY-MM-DD[T ]HH:MM:SS...`） | 系统提示词首部注入当前时间会导致后续全部 `tools` 与历史轮次缓存每轮清零；应将动态时间移至最新一条用户消息尾部 |
| `uuid_in_prefix` | 分歧窗口命中 `8-4-4-4-12` 十六进制 UUID / 请求追踪 ID | 易变会话或请求 ID 写入前缀导致逐轮失配；应从 `system` / `tools` 前缀中移除易变追踪标识 |
| `system_prompt_mutation` | 规范化后的 `system` 字段在相邻请求间发生变更 | 系统提示词跨轮被改写会导致整条上下文前缀失效；应保持 `system` 字节级恒定，将轮次状态追加至消息尾部 |
| `tools_schema_mutation` | 规范化排序后的 `tools` 定义或描述发生增删改 | 动态拼接工具描述会破坏 `tools` 之后全部历史消息的前缀命中；应冻结工具 Schema 集合 |
| `message_history_mutation` | `system` 与 `tools` 一致，但重叠范围内的历史 `messages` 被改写 | 改写或裁剪早期历史轮次会自修改点起截断缓存；多轮消息历史应保持严格仅追加（Append-Only） |

### 3. 双协议确定性 SQLite 缓存与跨凭据隔离

| 维度 | 网关处理策略 |
| :--- | :--- |
| **兼容协议端点** | OpenAI `POST /v1/chat/completions` 与 Anthropic `POST /v1/messages`（自动识别 `usage.prompt_tokens`/`completion_tokens` 或 `input_tokens`/`output_tokens`） |
| **缓存准入条件** | 请求同时满足 `temperature <= 0.1`（未传或 `null` 按 `0.0` 计）且 `stream` 为假（非流式） |
| **跨凭据安全隔离** | `cache_key = sha256({"auth_scope": sha256("auth:<Authorization>\x00key:<x-api-key>"), "endpoint": path, "request": canon})`；不同 API Key 或匿名与带凭据请求之间完全隔离，绝不串读缓存，且数据库零明文密钥 |
| **响应状态头** | `X-Local-Cache: HIT`（SQLite 本地直接返回 `200`，零上游请求）；`X-Local-Cache: MISS`（转发上游，若返回 `200` JSON 则经 `redact_obj` 脱敏后写入 `cache_entries`）；`X-Local-Cache: BYPASS`（`temperature > 0.1` 或流式请求直接透传） |

### 4. 离线会话日志审计（`analyze-logs`）、合成基准（`bench`）与数据模型

- **`analyze-logs`**：只读扫描指定 `--path` 的 JSONL 会话日志（未指定时默认在 `%APPDATA%/orca/agy-sessions` 下按修改时间倒序检索最近 `3` 份非空 `transcript.jsonl`），自动跳过损坏 JSON 行（记入 `corrupt_lines_skipped`），抽取 `output`、`content`、`result`、`stdout`、`stderr`、`response`、`text`、`tool_response` 等字段中长度 `>= --min-chars` 的文本块模拟压缩收益，导出 `prompt-cache-gw.audit/v1` 脱敏 JSON 与深蓝灰对比 HTML 报告。
- **`bench`**：内置零外部文件依赖的高噪日志基准（含 120 行 ANSI 日志、`\r` 进度刷新帧、40 行重复重试及末尾 `ERROR` 断言失败行），用于快速校验压缩吞吐耗时与错误行零丢失不变量（`error_preserved: true`）。

| 存储表 / 输出结构 | 关键字段与用途 |
| :--- | :--- |
| SQLite `cache_entries` | `cache_key`（主键，含 `auth_scope` 隔离摘要）、`endpoint`、`model`、`response_json`（经 `redact_obj` 脱敏）、`prompt_tokens`、`completion_tokens`、`saved_tokens_est`、`hits`、`created_at`、`last_hit_at` |
| SQLite `prefix_breaks` | `id`、`ts`、`endpoint`、`byte_offset`（首字节分歧位置）、`cause`（五类断链根因枚举）、`lost_tokens_est`、`prev_snippet`、`curr_snippet`、`fix_hint`（`GET /stats` 默认返回最近 `20` 条告警） |
| JSON `prompt-cache-gw.audit/v1` | `files_scanned`、`corrupt_lines_skipped`、`total_blocks`、`raw_chars` / `compressed_chars` / `saved_chars`、`raw_tokens_est` / `compressed_tokens_est` / `saved_tokens_est`、`saved_pct`、`ansi_stripped`、`cr_frames_stripped`、`dup_lines_collapsed`、`files` 明细与前 `20` 条 `top_savings` 样本 |
| 离线体检 HTML (`--html`) | 自包含深蓝灰面板（`#0f172a` / `#162033` / `#1e293b`）：顶部扫描元数据、4 项核心 KPI 卡片、压缩前后估算 Token 内联 SVG 对比条形图及 Top 20 脱敏节省样本表（标注 `critical_lines_kept` 保真报错行数） |

## 安装与接口速查手册

仅需 Python `>= 3.10`（最新安全加固发布标签为 `v1.0.1`，包元数据与 `--version` 协议基线版本为 `1.0.0`）。可直接运行单文件脚本或注册 `prompt-cache-gw` 入口：

```bash
python -B prompt_cache_gw.py --version
# 可选：注册命令行入口 prompt-cache-gw（零第三方依赖）
pip install --no-deps -e .
```

### CLI 子命令与参数全表

| 子命令 | 参数 | 默认值 | 说明 |
| :--- | :--- | :--- | :--- |
| 全局 | `--version` | — | 打印 `prompt_cache_gw 1.0.0` 版本号并退出（退出码 `0`） |
| `serve` | `--upstream <URL>` | 必填 | 上游 OpenAI 或 Anthropic 基础 URL（仅允许 `http://` 或 `https://`，禁止内嵌 `user:pass@`） |
| `serve` | `--port <INT>` | `0` | 本地 `127.0.0.1` 监听端口；`0` 表示由操作系统自动分配空闲端口并在标准输出打印 JSON 绑定信息 |
| `serve` | `--db <PATH>` | `state/cache.db` | 本地 SQLite 缓存与前缀断链审计库路径（拒绝符号链接与重解析点） |
| `serve` | `--admin-token-env <VAR>` | `PROMPT_CACHE_GW_ADMIN_TOKEN` | 指定读取 `/stats` 管理令牌的环境变量名；若该环境变量未设置或为空，启动时自动在内存生成 32 位随机十六进制令牌 |
| `analyze-logs` | `--path <FILE>` | `None`（可重复传参） | 显式指定 1 个或多个 JSONL 会话日志文件路径；省略时自动扫描近期 `transcript.jsonl` |
| `analyze-logs` | `--max-files <INT>` | `3` | 未传 `--path` 时自动检索的最近日志最大文件数 |
| `analyze-logs` | `--min-chars <INT>` | `300` | 纳入熵压缩评估的最小文本块字符长度 |
| `analyze-logs` | `--html <PATH>` | `None` | 输出深蓝灰离线熵压缩体检 HTML 报告路径（原子写入，拒绝覆盖受保护扩展名） |
| `analyze-logs` | `--json-out <PATH>` | `None` | 输出 `prompt-cache-gw.audit/v1` 脱敏 JSON 审计报告路径 |
| `analyze-logs` | `--json` | `False` | 向标准输出打印完整 JSON 审计报告 |
| `bench` | `--json` | `False` | 运行合成高噪日志压缩基准并以 JSON 输出耗时、节省比例与 `error_preserved` 校验结果 |

**环境变量速查**
- `PROMPT_CACHE_GW_ADMIN_TOKEN`（或 `--admin-token-env` 指定变量）：访问 `GET /stats` 所需的 `X-Admin-Token` 期望值。
- `APPDATA`：`analyze-logs` 未传 `--path` 时用于定位 `%APPDATA%/orca/agy-sessions/**/transcript.jsonl`。
- `PROMPTCACHEGW_PRIVACY_DENYLIST`：`tests/test_privacy.py` 运行时扩展敏感词黑名单（英文逗号分隔，亦支持 `.privacy-denylist` 文件）。

### HTTP 路由、请求头与状态码速查表

| 方法与路由 | 鉴权与请求头 | 核心响应头与返回结构 | 状态码说明 |
| :--- | :--- | :--- | :--- |
| `POST /v1/chat/completions` | 透传 `Authorization`（仅内存） | `X-Local-Cache: HIT \| MISS \| BYPASS`、`X-Content-Type-Options: nosniff` | `200` 正常；`400` 非法 JSON/包头；`403` L7 护盾拦截；`408` 读取超时；`413` 包体超 `4 MiB`；`502` 上游不可达或超 `16 MiB` |
| `POST /v1/messages` | 透传 `x-api-key`、`Authorization`、`anthropic-version`（仅内存） | `X-Local-Cache: HIT \| MISS \| BYPASS`、`X-Content-Type-Options: nosniff` | 同上；上游若返回 `301/302` 等重定向将被拦截并原样返回状态码而不跟随跳转 |
| `GET /health` | 无需管理令牌（受 L7 `Host` 护盾保护） | `{"ok": true, "port": <int>}` | `200` 存活；`403` 非回环 `Host` / 跨域拦截 |
| `GET /stats` | 必传 `X-Admin-Token: <token>` | `{"ok": true, "total_requests", "hits", "misses", "bypassed", "hit_rate_pct", "tool_saved_chars", "tool_saved_tokens_est", "cached_entries", "db_hits", "db_saved_tokens_est", "prefix_breaks": [...]}` | `200` 鉴权通过；`401` 令牌缺失或不匹配；`403` L7 护盾拦截 |
| `OPTIONS *` | 受 L7 `Host` / `Origin` 护盾保护 | `{"ok": true}` | `204` 预检通过；`403` 跨源拦截 |

### 多场景实战示例

```bash
# 1. 运行内置保错熵压缩基准
python -B prompt_cache_gw.py bench --json

# 2. 只读审计本地 JSONL 会话日志并生成离线 HTML 与 JSON 体检报告
python -B prompt_cache_gw.py analyze-logs \
  --path path/to/transcript.jsonl \
  --min-chars 300 \
  --html state/cache-audit.html \
  --json-out state/cache-audit.json \
  --json

# 3. 设置管理令牌并启动回环缓存网关（--port 0 自动分配空闲端口）
export PROMPT_CACHE_GW_ADMIN_TOKEN="local-admin-token-example"
python -B prompt_cache_gw.py serve \
  --upstream https://api.example.com \
  --port 0 \
  --db state/cache.db

# 4. 通过网关发起确定性请求并查询命中率与前缀断链记录
curl -sS http://127.0.0.1:<port>/health
curl -sS -H "X-Admin-Token: $PROMPT_CACHE_GW_ADMIN_TOKEN" http://127.0.0.1:<port>/stats
```

## 设计原则与安全边界

- **严格回环绑定与按需启停**：`PromptCacheGatewayServer` 强制校验 `host in ("127.0.0.1", "localhost")`，传入 `0.0.0.0` 或外部网卡地址立即抛出 `ValueError`；绝不修改操作系统代理配置，进程退出即释放端口。
- **L7 DNS 重绑定、CSRF 与走私防护**：`_check_l7_shield` 强制要求单一且精确匹配本地回环的 `Host` 头，拦截非回环 `Origin` 与非 `same-origin`/`none` 的 `Sec-Fetch-Site` 请求（返回 `403`）；拒绝 `Transfer-Encoding` 分块请求与重复 `Content-Length`（返回 `400`），限制请求体 `<= 4 MiB`、上游响应 `<= 16 MiB`、套接字读取超时 `15.0s`（超时返回 `408`），并递归清洗孤立 UTF-16 代理项（`\uD800-\uDFFF` -> `U+FFFD`）。
- **上游零重定向防 SSRF 与零密钥落盘**：使用自定义 `_NoRedirectHandler` 阻断 `301/302/303/307/308` 自动跳转，防止恶意或被劫持上游通过重定向将 `Authorization` / `x-api-key` 泄露至内网端点；所有认证头仅在内存中转发，响应落库与报告生成前均经 `redact_obj` 清洗 `Bearer`、`sk-*`、`AIza*`、`ghp_*`、`github_pat_*`、邮箱及本地用户目录（`C:\Users\<USER>`），同时静默 `BaseHTTPRequestHandler` 日志输出。
- **恒时鉴权、防重解析点原子写与零外链 HTML**：`/stats` 采用 `hmac.compare_digest` 恒时比对字节流；SQLite 打开与报告原子写入均通过 `os.lstat` 检测符号链接及 Windows NTFS 重解析点（`FILE_ATTRIBUTE_REPARSE_POINT`），并禁止覆盖 `.py`、`.exe`、`.db` 等受保护后缀；审计 HTML 采用深蓝灰主题（`#0f172a` / `#162033` / `#1e293b`），零外部 URL、零 `setInterval` 并执行全量 XSS 转义。
- **已知设计限制**：流式请求（`stream: true`）与采样温度 `temperature > 0.1` 的非确定性请求按设计绕过本地 SQLite 缓存（仍执行工具输出压缩与前缀断链诊断）；网关仅接收带明确 `Content-Length` 的请求体；前缀断链比对基于当前网关进程内同一端点的上一次请求快照。

## 项目结构与测试排障

```text
PromptCacheGW/
├── .github/workflows/ci.yml        # Ubuntu + Windows (Python 3.12) 双平台离线 CI
├── tests/
│   ├── __init__.py
│   ├── test_privacy.py             # 4 项仓库隐私结构、敏感词与禁入二进制门禁单测
│   └── test_prompt_cache_gw.py     # 22 项核心单测与回环安全集成测试（压缩/断链/隔离/L7/SSRF/走私）
├── .gitignore
├── CHANGELOG.md
├── LICENSE                         # MIT 开源协议
├── README.md
├── prompt_cache_gw.py              # 单文件零依赖网关、压缩器、前缀诊断器与日志审计 CLI
└── pyproject.toml                  # 标准 PEP 621 元数据（prompt-cache-gw 命令行入口）
```

运行离线字节码编译校验与完整测试套件（实测共 **26** 个单元与回环集成测试用例全部通过）：

```bash
python -B -m compileall -q prompt_cache_gw.py tests
python -B -m unittest discover -s tests -v
```

### 常见问题排障表

| 现象 | 常见原因 | 处理方式 |
| :--- | :--- | :--- |
| 请求始终返回 `X-Local-Cache: BYPASS` | 请求体中 `stream: true`，或显式传入了 `temperature > 0.1` | 本地确定性缓存仅对非流式且 `temperature <= 0.1` 的请求生效；评测或确定性抽取任务请设置 `temperature: 0` 且关闭 `stream` |
| 相同请求体再次调用仍返回 `X-Local-Cache: MISS` | 两次请求携带了不同的 `Authorization` / `x-api-key` 请求头，或前一次上游返回了非 `200` 状态码 | 网关按认证凭据 SHA-256 作用域严格隔离缓存且仅缓存 HTTP `200` 有效 JSON 响应，确认调用方使用一致的凭据且上游响应正常 |
| 访问 `GET /stats` 返回 `401 unauthorized` | 未传 `X-Admin-Token` 头、令牌不匹配，或启动前未设置 `PROMPT_CACHE_GW_ADMIN_TOKEN` 导致使用了随机内存令牌 | 启动 `serve` 前显式导出 `PROMPT_CACHE_GW_ADMIN_TOKEN` 环境变量，并在请求头中传入完全一致的 `X-Admin-Token` |
| 本地请求返回 `403 host_not_allowed` 或 `cross_origin_blocked` | `Host` 头不是 `127.0.0.1` / `localhost`，或浏览器跨站请求携带了外部 `Origin` / `Sec-Fetch-Site: cross-site` | 确保客户端直接请求 `http://127.0.0.1:<port>`，避免通过外部域名别名或跨源网页脚本直接发起调用 |
| `analyze-logs` 输出 `files=0 blocks=0` | 未传 `--path` 且默认 `%APPDATA%/orca/agy-sessions` 下无日志，或工具输出均短于 `--min-chars 300` | 使用 `--path /path/to/transcript.jsonl` 显式指定 JSONL 日志路径，必要时调小 `--min-chars`（如 `--min-chars 100`） |
| 导出报告或初始化数据库抛出 `ValueError` | `--html` / `--json-out` 后缀属于受保护类型（如 `.py`、`.db`），或目标路径及父目录包含符号链接 / NTFS Junction | 将输出路径指向常规物理目录（如 `state/cache-audit.html`、`state/cache.db`），避免穿越软链或重解析点目录 |

## 开源协议

本项目基于 [MIT License](LICENSE) 开源。

---

<a id="english-documentation"></a>
<details>
<summary>English Documentation</summary>

# PromptCacheGW

**Repository:** <https://github.com/3090568928-hub/PromptCacheGW> · **Release:** `v1.0.1` · **Python:** `>=3.10` (0 external dependencies)

PromptCacheGW is a zero-dependency, loopback-only (`127.0.0.1`), on-demand local gateway and offline transcript audit toolkit providing deterministic SQLite response caching, error-preserving tool-output entropy compression, and byte-exact Prompt Cache prefix-break diagnostics for OpenAI (`/v1/chat/completions`) and Anthropic (`/v1/messages`) APIs.

## Gateway Data Flow

```mermaid
flowchart LR
    A["Client Request (/v1/chat/completions or /v1/messages)"] --> B["L7 Loopback Shield (Host / Origin / Sec-Fetch-Site & 4 MiB Limit)"]
    B --> C["Entropy Compressor (Strip ANSI & CR / Collapse Dupes / Keep ERROR & Traceback)"]
    C --> D["Canonicalizer (Sort Keys & Tools / Trim Trailing Whitespace)"]
    D --> E["Prefix-Break Diagnostician (Overlapping Prefix Byte Diff & Lost Token Estimate)"]
    D --> F{"Deterministic? (temperature <= 0.1 & not stream)"}
    F -- "Credential-Scoped SQLite HIT" --> G["Instant Local Response (X-Local-Cache: HIT)"]
    F -- "MISS / BYPASS" --> H["Safe Upstream Forward (No 30x Redirects / Auth In-Memory Only)"]
    H --> I["Redact Secrets & Persist HTTP 200 JSON"]
    I --> J["Client Response (X-Local-Cache: MISS / BYPASS)"]
```

## Core Capabilities & Diagnostics Matrix

| Module | Mechanism & Guarantees |
| :--- | :--- |
| **Error-Preserving Compressor** | Strips ANSI CSI/OSC escapes and `\r` progress frames, collapses `>= 3` consecutive duplicate lines, and truncates over `120` lines / `6000` chars while preserving `30` head lines, `25` tail lines, and up to `60` critical `ERROR`/`FAIL`/`Traceback`/`TIMEOUT` lines (~`76%` savings on synthetic benchmark). |
| **Byte-Exact Prefix Diagnostics** | Compares overlapping canonical prefixes (`min(len(prev_msgs), len(curr_msgs))` — append-only turns produce zero false positives) and classifies breaks into `timestamp_in_prefix`, `uuid_in_prefix`, `system_prompt_mutation`, `tools_schema_mutation`, and `message_history_mutation`. |
| **Credential-Scoped SQLite Cache** | Serves `temperature <= 0.1`, non-streaming requests locally (`X-Local-Cache: HIT`) keyed by `sha256(auth_scope + endpoint + canonical_request)` so callers with different credentials never share cache entries while zero plaintext secrets touch disk. |
| **Loopback & L7 Security** | Refuses non-loopback binds, blocks DNS rebinding & cross-origin requests (`403`), rejects `Transfer-Encoding` & duplicate `Content-Length` (`400`), blocks upstream `30x` SSRF redirects, verifies `/stats` `X-Admin-Token` via `hmac.compare_digest`, and refuses symlink / NTFS reparse-point writes. |

## CLI & HTTP Quick Start

```bash
# 1. Check CLI version and run synthetic compression benchmark
python -B prompt_cache_gw.py --version
python -B prompt_cache_gw.py bench --json

# 2. Run read-only compression audit on JSONL session transcripts
python -B prompt_cache_gw.py analyze-logs \
  --path path/to/transcript.jsonl \
  --html state/cache-audit.html \
  --json-out state/cache-audit.json \
  --json

# 3. Start on-demand loopback gateway (--port 0 picks an available port)
export PROMPT_CACHE_GW_ADMIN_TOKEN="local-admin-token-example"
python -B prompt_cache_gw.py serve \
  --upstream https://api.example.com \
  --port 0 \
  --db state/cache.db

# 4. Probe liveness and query admin stats
curl -sS http://127.0.0.1:<port>/health
curl -sS -H "X-Admin-Token: $PROMPT_CACHE_GW_ADMIN_TOKEN" http://127.0.0.1:<port>/stats
```

## Offline Testing

```bash
python -B -m compileall -q prompt_cache_gw.py tests
python -B -m unittest discover -s tests -v
```

Runs **26** offline tests (`22` unit & loopback security tests in `tests/test_prompt_cache_gw.py` + `4` repository privacy & hygiene gates in `tests/test_privacy.py`, extensible via `PROMPTCACHEGW_PRIVACY_DENYLIST` or `.privacy-denylist`).

## License

Released under the [MIT License](LICENSE).

</details>
