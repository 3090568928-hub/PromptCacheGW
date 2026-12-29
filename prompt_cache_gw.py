#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""prompt-cache-gw: Zero-dependency local OpenAI/Anthropic cache, tool-output entropy compressor,
and Prompt Cache prefix-break diagnostic gateway.

Pure Python 3.12 standard library (zero external packages, sys.dont_write_bytecode = True).
Loopback-only (127.0.0.1), on-demand, zero proxy modifications.
Upstream API credentials are forwarded in memory only and NEVER persisted to SQLite or reports.
"""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import argparse
import datetime as _dt
import hashlib
import hmac
import html
import http.server
import json
import math
import os
import re
import secrets
import socket
import socketserver
import sqlite3
import stat
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Sequence

__version__ = "1.0.0"

_MAX_BODY_BYTES = 4 * 1024 * 1024  # 4 MiB
_MAX_UPSTREAM_BYTES = 16 * 1024 * 1024  # 16 MiB
_SURROGATE_RE = re.compile(r"[\ud800-\udfff]")
_FORBIDDEN_OUT_EXTS = frozenset({
    ".py",
    ".pyc",
    ".pyo",
    ".exe",
    ".dll",
    ".bat",
    ".cmd",
    ".ps1",
    ".vbs",
    ".db",
    ".sqlite",
    ".sqlite3",
})

# ANSI CSI / OSC escape sequences
_ANSI_RE = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])")
_CRITICAL_LINE_RE = re.compile(
    r"(?i)\b(?:ERROR|FAIL(?:ED|URE)?|CRITICAL|EXCEPTION|TRACEBACK|ASSERTIONERROR|FATAL|PANIC|TIMEOUT|WINERROR)\b"
)
_TIMESTAMP_RE = re.compile(
    r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b"
)
_UUID_RE = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")

# Strict secret / PII redaction before ANY persistence
_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9._~+/=-]{8,512}"), r"\1[REDACTED]"),
    (re.compile(r"\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{12,200}\b"), "[REDACTED_SK]"),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{20,120}\b"), "[REDACTED_GOOGLE_KEY]"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{12,120}\b"), "[REDACTED_GH_TOKEN]"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{12,160}\b"), "[REDACTED_GH_TOKEN]"),
    (re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "[REDACTED_EMAIL]"),
    (re.compile(r"""(?i)(["']?(?:authorization|x-api-key|api[_-]?key|access[_-]?token|bridge[_-]?token|auth[_.-]?token)["']?\s*[:=]\s*["']?)([^\s"',;}\]]{6,512})"""), r"\1[REDACTED]"),
)
_WIN_USER_RE = re.compile(r"(?i)([A-Z]:\\Users\\)([^\\/:*?\"<>|\r\n]+)")
_WIN_USER_FWD_RE = re.compile(r"(?i)([A-Z]:/Users/)([^\\/:*?\"<>|\r\n]+)")
_LOCAL_USER_TOKEN = (os.environ.get("USERNAME") or "").strip()
_SENSITIVE_KEYS = frozenset({
    "authorization",
    "x-api-key",
    "api_key",
    "apikey",
    "access_token",
    "bridge_token",
    "auth_token",
    "password",
    "cookie",
    "secret",
})


def redact_text(value: str) -> str:
    """Redact credentials, API keys, emails, and local user profile paths."""
    if not value:
        return ""
    s = str(value)
    for pat, repl in _SECRET_PATTERNS:
        s = pat.sub(repl, s)
    s = _WIN_USER_RE.sub(r"\1<USER>", s)
    s = _WIN_USER_FWD_RE.sub(r"\1<USER>", s)
    if len(_LOCAL_USER_TOKEN) >= 2 and _LOCAL_USER_TOKEN in s:
        s = s.replace(_LOCAL_USER_TOKEN, "<USER>")
    return s


def redact_obj(obj: Any) -> Any:
    """Recursively redact sensitive keys and string values before persistence."""
    if isinstance(obj, str):
        return redact_text(obj)
    if isinstance(obj, list):
        return [redact_obj(x) for x in obj]
    if isinstance(obj, tuple):
        return [redact_obj(x) for x in obj]
    if isinstance(obj, dict):
        out: dict[Any, Any] = {}
        for k, v in obj.items():
            kl = str(k).strip().lower()
            if kl in _SENSITIVE_KEYS and isinstance(v, str) and v:
                out[k] = "[REDACTED]"
            else:
                out[k] = redact_obj(v)
        return out
    return obj


def estimate_tokens(text: str) -> int:
    """Fast deterministic token estimator tuned for mixed CJK + English/code text."""
    if not text:
        return 0
    cjk = 0
    other = 0
    for ch in text:
        code = ord(ch)
        if 0x4E00 <= code <= 0x9FFF or 0x3000 <= code <= 0x303F or 0xFF00 <= code <= 0xFFEF:
            cjk += 1
        else:
            other += 1
    return int(math.ceil(cjk * 1.25 + other / 3.8))


def _sanitize_surrogates_str(value: str) -> str:
    """Replace unpaired UTF-16 surrogates with U+FFFD so UTF-8 encoding never crashes."""
    return _SURROGATE_RE.sub("\ufffd", value) if _SURROGATE_RE.search(value) else value


def _sanitize_json_obj(obj: Any) -> Any:
    """Recursively scrub unpaired UTF-16 surrogates decoded from \\uD800-\\uDFFF JSON escapes."""
    if isinstance(obj, str):
        return _sanitize_surrogates_str(obj)
    if isinstance(obj, list):
        return [_sanitize_json_obj(x) for x in obj]
    if isinstance(obj, tuple):
        return [_sanitize_json_obj(x) for x in obj]
    if isinstance(obj, dict):
        return {
            (_sanitize_surrogates_str(k) if isinstance(k, str) else k): _sanitize_json_obj(v)
            for k, v in obj.items()
        }
    return obj


def _is_reparse_or_symlink(path: Path) -> bool:
    """Return True if path itself is a symlink or Windows NTFS reparse point / junction."""
    try:
        st = os.lstat(path)
    except OSError:
        return False
    if stat.S_ISLNK(st.st_mode):
        return True
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)
    return bool(getattr(st, "st_file_attributes", 0) & reparse_flag)


def _safe_json_for_script(obj: Any) -> str:
    raw = json.dumps(_sanitize_json_obj(obj), ensure_ascii=False, separators=(",", ":"))
    return (
        raw.replace("&", "\\u0026")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def _atomic_write_text(path: Path, text: str) -> None:
    if path.suffix.lower() in _FORBIDDEN_OUT_EXTS:
        raise ValueError(f"Refusing to overwrite protected file type: {path.suffix}")
    if os.path.lexists(path):
        if _is_reparse_or_symlink(path):
            raise ValueError("Refusing to write through symlink or NTFS reparse point")
        if path.is_dir():
            raise ValueError("Output target is a directory")
    if os.path.lexists(path.parent) and _is_reparse_or_symlink(path.parent):
        raise ValueError("Refusing to write inside symlink or NTFS reparse-point parent directory")
    path.parent.mkdir(parents=True, exist_ok=True)
    if _is_reparse_or_symlink(path.parent):
        raise ValueError("Refusing to write inside symlink or NTFS reparse-point parent directory")
    safe_bytes = _sanitize_surrogates_str(text).encode("utf-8", errors="replace")
    tmp = path.parent / f".{path.name}.tmp.{os.getpid()}.{secrets.token_hex(6)}"
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(safe_bytes)
        os.replace(tmp, path)
    finally:
        if os.path.lexists(tmp):
            try:
                tmp.unlink()
            except OSError:
                pass


# ---------------------------------------------------------------------------
# 1. Tool-output entropy compressor
# ---------------------------------------------------------------------------

def compress_tool_output(
    text: str,
    *,
    max_lines: int = 120,
    max_chars: int = 6000,
    head_lines: int = 30,
    tail_lines: int = 25,
    max_critical_lines: int = 60,
) -> dict[str, Any]:
    """Compress verbose tool output while preserving critical ERROR/FAIL/Traceback lines."""
    raw = str(text or "")
    raw_chars = len(raw)
    raw_tok = estimate_tokens(raw)
    if not raw:
        return {
            "text": "",
            "raw_chars": 0,
            "compressed_chars": 0,
            "raw_tokens_est": 0,
            "compressed_tokens_est": 0,
            "saved_chars": 0,
            "saved_tokens_est": 0,
            "saved_pct": 0.0,
            "ansi_stripped": 0,
            "cr_frames_stripped": 0,
            "dup_lines_collapsed": 0,
            "critical_lines_kept": 0,
            "truncated": False,
        }

    # Step 1: Strip ANSI escape sequences
    cleaned, ansi_count = _ANSI_RE.subn("", raw)

    # Step 2: Collapse \r progress-bar overwrite frames
    cleaned = cleaned.replace("\r\n", "\n")
    cr_stripped = 0
    norm_lines: list[str] = []
    for line in cleaned.split("\n"):
        if "\r" in line:
            parts = [p for p in line.split("\r") if p]
            cr_stripped += max(0, line.count("\r"))
            norm_lines.append(parts[-1] if parts else "")
        else:
            norm_lines.append(line.rstrip())

    # Step 3: Collapse consecutive identical lines (>= 3)
    collapsed: list[str] = []
    dup_collapsed = 0
    i = 0
    n = len(norm_lines)
    while i < n:
        cur = norm_lines[i]
        j = i + 1
        while j < n and norm_lines[j] == cur:
            j += 1
        run = j - i
        if run >= 3:
            collapsed.append(cur)
            collapsed.append(f"[×{run} identical lines collapsed]")
            collapsed.append(cur)
            dup_collapsed += run - 2
        else:
            collapsed.extend(norm_lines[i:j])
        i = j

    # Step 4: Smart structural truncation preserving head, tail, and ALL critical lines (bounded)
    truncated = False
    critical_kept = 0
    total_lines = len(collapsed)
    cur_text = "\n".join(collapsed)

    if total_lines > max_lines or len(cur_text) > max_chars:
        truncated = True
        head_end = min(head_lines, total_lines)
        tail_start = max(head_end, total_lines - tail_lines)
        keep_indices: set[int] = set(range(head_end)) | set(range(tail_start, total_lines))

        seen_crit: set[str] = set()
        for idx in range(head_end, tail_start):
            line = collapsed[idx]
            if _CRITICAL_LINE_RE.search(line):
                key = line.strip()[:140]
                if critical_kept < max_critical_lines and key not in seen_crit:
                    keep_indices.add(idx)
                    seen_crit.add(key)
                    critical_kept += 1

        out_lines: list[str] = []
        sorted_idx = sorted(keep_indices)
        prev = -1
        for idx in sorted_idx:
            if prev >= 0 and idx > prev + 1:
                omitted = idx - prev - 1
                out_lines.append(f"[... {omitted} lines omitted ...]")
            out_lines.append(collapsed[idx])
            prev = idx
        cur_text = "\n".join(out_lines)

        # If still over max_chars (e.g. a single massive minified line), keep head + tail chars
        if len(cur_text) > max_chars and max_chars >= 200:
            half = (max_chars - 60) // 2
            omitted_c = len(cur_text) - 2 * half
            cur_text = f"{cur_text[:half]}\n[... {omitted_c} chars omitted ...]\n{cur_text[-half:]}"

    comp_chars = len(cur_text)
    comp_tok = estimate_tokens(cur_text)
    if comp_chars >= raw_chars and ansi_count == 0 and cr_stripped == 0:
        cur_text = raw
        comp_chars = raw_chars
        comp_tok = raw_tok

    saved_chars = max(0, raw_chars - comp_chars)
    saved_tok = max(0, raw_tok - comp_tok)
    saved_pct = (saved_chars / raw_chars * 100.0) if raw_chars > 0 else 0.0

    return {
        "text": cur_text,
        "raw_chars": raw_chars,
        "compressed_chars": comp_chars,
        "raw_tokens_est": raw_tok,
        "compressed_tokens_est": comp_tok,
        "saved_chars": saved_chars,
        "saved_tokens_est": saved_tok,
        "saved_pct": round(saved_pct, 2),
        "ansi_stripped": ansi_count,
        "cr_frames_stripped": cr_stripped,
        "dup_lines_collapsed": dup_collapsed,
        "critical_lines_kept": critical_kept,
        "truncated": truncated,
    }


def compress_request_tool_outputs(payload: dict[str, Any]) -> tuple[dict[str, Any], dict[str, int]]:
    """Return a copy of OpenAI/Anthropic request with tool outputs compressed + stats."""
    stats = {"tool_blocks": 0, "saved_chars": 0, "saved_tokens_est": 0}
    if not isinstance(payload, dict):
        return payload, stats

    def _comp_str(s: str) -> str:
        res = compress_tool_output(s)
        stats["tool_blocks"] += 1
        stats["saved_chars"] += res["saved_chars"]
        stats["saved_tokens_est"] += res["saved_tokens_est"]
        return res["text"]

    msgs = payload.get("messages")
    if not isinstance(msgs, list):
        return payload, stats

    new_msgs: list[Any] = []
    for msg in msgs:
        if not isinstance(msg, dict):
            new_msgs.append(msg)
            continue
        m_copy = dict(msg)
        role = str(m_copy.get("role") or "")
        content = m_copy.get("content")
        if role == "tool" and isinstance(content, str):
            m_copy["content"] = _comp_str(content)
        elif isinstance(content, list):
            new_blocks: list[Any] = []
            for blk in content:
                if isinstance(blk, dict) and blk.get("type") == "tool_result":
                    b_copy = dict(blk)
                    bc = b_copy.get("content")
                    if isinstance(bc, str):
                        b_copy["content"] = _comp_str(bc)
                    elif isinstance(bc, list):
                        inner: list[Any] = []
                        for sub in bc:
                            if isinstance(sub, dict) and sub.get("type") == "text" and isinstance(sub.get("text"), str):
                                sc = dict(sub)
                                sc["text"] = _comp_str(sc["text"])
                                inner.append(sc)
                            else:
                                inner.append(sub)
                        b_copy["content"] = inner
                    new_blocks.append(b_copy)
                else:
                    new_blocks.append(blk)
            m_copy["content"] = new_blocks
        new_msgs.append(m_copy)

    out = dict(payload)
    out["messages"] = new_msgs
    return out, stats


# ---------------------------------------------------------------------------
# 2. Request canonicalizer & Prompt Cache prefix-break diagnostician
# ---------------------------------------------------------------------------

def _strip_trailing_ws(obj: Any) -> Any:
    if isinstance(obj, str):
        return "\n".join(line.rstrip() for line in obj.replace("\r\n", "\n").split("\n")).rstrip()
    if isinstance(obj, list):
        return [_strip_trailing_ws(x) for x in obj]
    if isinstance(obj, dict):
        return {k: _strip_trailing_ws(obj[k]) for k in sorted(obj.keys(), key=lambda x: str(x))}
    return obj


def _tool_sort_key(tool: Any) -> str:
    if isinstance(tool, dict):
        name = tool.get("name")
        if not name and isinstance(tool.get("function"), dict):
            name = tool["function"].get("name")
        return f"{name or ''}|{json.dumps(tool, sort_keys=True, ensure_ascii=False)}"
    return str(tool)


def canonicalize_request(payload: dict[str, Any]) -> dict[str, Any]:
    """Canonicalize request keys, tool order, and harmless trailing whitespace to stabilize KV-Cache."""
    if not isinstance(payload, dict):
        return {}
    clean = _strip_trailing_ws(payload)
    if isinstance(clean.get("tools"), list):
        clean["tools"] = sorted(clean["tools"], key=_tool_sort_key)
    return clean


def _extract_prefix_bytes(payload: dict[str, Any], *, keep_msgs: int | None = None) -> bytes:
    """Serialize stable prefix (system + tools + leading messages) to canonical UTF-8 JSON bytes."""
    canon = canonicalize_request(payload)
    prefix_obj: dict[str, Any] = {}
    for k in ("system", "tools"):
        if k in canon:
            prefix_obj[k] = canon[k]
    msgs = canon.get("messages")
    if isinstance(msgs, list):
        if keep_msgs is None:
            prefix_obj["messages"] = msgs
        else:
            prefix_obj["messages"] = msgs[:keep_msgs]
    return json.dumps(
        _sanitize_json_obj(prefix_obj),
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8", errors="replace")


def _classify_break_cause(prev_snip: str, curr_snip: str, prev_obj: dict[str, Any], curr_obj: dict[str, Any]) -> tuple[str, str]:
    if _TIMESTAMP_RE.search(prev_snip) or _TIMESTAMP_RE.search(curr_snip):
        return (
            "timestamp_in_prefix",
            "Move dynamic timestamps out of system/tools into the latest user message tail.",
        )
    if _UUID_RE.search(prev_snip) or _UUID_RE.search(curr_snip):
        return (
            "uuid_in_prefix",
            "Remove volatile UUID/request IDs from system/tools prefix to keep KV-Cache intact.",
        )
    if prev_obj.get("system") != curr_obj.get("system"):
        return (
            "system_prompt_mutation",
            "Keep system prompt byte-identical across turns; append per-turn context at the end.",
        )
    if prev_obj.get("tools") != curr_obj.get("tools"):
        return (
            "tools_schema_mutation",
            "Freeze and sort tool definitions across turns instead of mutating descriptions/schemas.",
        )
    return (
        "message_history_mutation",
        "Make message history strictly append-only; never rewrite earlier assistant/user/tool turns.",
    )


def diagnose_prefix_break(prev_payload: dict[str, Any], curr_payload: dict[str, Any]) -> dict[str, Any]:
    """Compare two consecutive canonicalized requests and locate exact first byte divergence."""
    prev_canon = canonicalize_request(prev_payload)
    curr_canon = canonicalize_request(curr_payload)

    prev_msgs = prev_canon.get("messages") if isinstance(prev_canon.get("messages"), list) else []
    curr_msgs = curr_canon.get("messages") if isinstance(curr_canon.get("messages"), list) else []
    # Only compare the overlapping prefix length (appending a new turn at the tail is NOT a break!)
    shared_len = min(len(prev_msgs), len(curr_msgs))
    prev_b = _extract_prefix_bytes(prev_canon, keep_msgs=shared_len)
    curr_b = _extract_prefix_bytes(curr_canon, keep_msgs=shared_len)

    if prev_b == curr_b:
        return {
            "broken": False,
            "byte_offset": -1,
            "lost_tokens_est": 0,
            "cause": None,
            "prev_snippet": "",
            "curr_snippet": "",
            "fix_hint": "",
            "shared_prefix_bytes": len(prev_b),
        }

    # Find exact first differing byte
    lim = min(len(prev_b), len(curr_b))
    offset = lim
    for i in range(lim):
        if prev_b[i] != curr_b[i]:
            offset = i
            break

    win_lo = max(0, offset - 32)
    win_hi_p = min(len(prev_b), offset + 64)
    win_hi_c = min(len(curr_b), offset + 64)
    prev_snip = redact_text(prev_b[win_lo:win_hi_p].decode("utf-8", errors="replace"))
    curr_snip = redact_text(curr_b[win_lo:win_hi_c].decode("utf-8", errors="replace"))

    lost_tail = prev_b[offset:].decode("utf-8", errors="replace")
    lost_tokens = estimate_tokens(lost_tail)
    cause, hint = _classify_break_cause(prev_snip, curr_snip, prev_canon, curr_canon)

    return {
        "broken": True,
        "byte_offset": offset,
        "lost_tokens_est": lost_tokens,
        "cause": cause,
        "prev_snippet": prev_snip,
        "curr_snippet": curr_snip,
        "fix_hint": hint,
        "shared_prefix_bytes": offset,
    }


# ---------------------------------------------------------------------------
# 3. Local SQLite exact cache & loopback HTTP gateway
# ---------------------------------------------------------------------------

class CacheStore:
    """Thread-safe SQLite store for redacted deterministic response cache and prefix-break alerts."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        if os.path.lexists(self.db_path) and _is_reparse_or_symlink(self.db_path):
            raise ValueError("Refusing to open SQLite cache DB through symlink or reparse point")
        if os.path.lexists(self.db_path.parent) and _is_reparse_or_symlink(self.db_path.parent):
            raise ValueError("Refusing to open SQLite cache DB inside symlink or reparse-point directory")
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS cache_entries (
                    cache_key TEXT PRIMARY KEY,
                    endpoint TEXT NOT NULL,
                    model TEXT NOT NULL,
                    response_json TEXT NOT NULL,
                    prompt_tokens INTEGER NOT NULL DEFAULT 0,
                    completion_tokens INTEGER NOT NULL DEFAULT 0,
                    saved_tokens_est INTEGER NOT NULL DEFAULT 0,
                    hits INTEGER NOT NULL DEFAULT 0,
                    created_at REAL NOT NULL,
                    last_hit_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS prefix_breaks (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts REAL NOT NULL,
                    endpoint TEXT NOT NULL,
                    byte_offset INTEGER NOT NULL,
                    cause TEXT NOT NULL,
                    lost_tokens_est INTEGER NOT NULL,
                    prev_snippet TEXT NOT NULL,
                    curr_snippet TEXT NOT NULL,
                    fix_hint TEXT NOT NULL
                );
                """
            )
            self._conn.commit()

    def get(self, cache_key: str) -> dict[str, Any] | None:
        now = time.time()
        with self._lock:
            row = self._conn.execute(
                "SELECT response_json, prompt_tokens, completion_tokens FROM cache_entries WHERE cache_key = ?",
                (cache_key,),
            ).fetchone()
            if not row:
                return None
            saved = int(row["prompt_tokens"]) + int(row["completion_tokens"])
            self._conn.execute(
                "UPDATE cache_entries SET hits = hits + 1, saved_tokens_est = saved_tokens_est + ?, last_hit_at = ? WHERE cache_key = ?",
                (saved, now, cache_key),
            )
            self._conn.commit()
            return json.loads(row["response_json"])

    def put(
        self,
        cache_key: str,
        endpoint: str,
        model: str,
        response_obj: dict[str, Any],
        prompt_tokens: int,
        completion_tokens: int,
    ) -> None:
        safe_resp = _sanitize_json_obj(redact_obj(response_obj))
        resp_json = json.dumps(safe_resp, ensure_ascii=False, separators=(",", ":"))
        now = time.time()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO cache_entries (cache_key, endpoint, model, response_json, prompt_tokens, completion_tokens, saved_tokens_est, hits, created_at, last_hit_at)
                VALUES (?, ?, ?, ?, ?, ?, 0, 0, ?, ?)
                ON CONFLICT(cache_key) DO UPDATE SET
                    response_json = excluded.response_json,
                    prompt_tokens = excluded.prompt_tokens,
                    completion_tokens = excluded.completion_tokens,
                    last_hit_at = excluded.last_hit_at
                """,
                (cache_key, endpoint, str(model or ""), resp_json, int(prompt_tokens), int(completion_tokens), now, now),
            )
            self._conn.commit()

    def record_prefix_break(self, endpoint: str, brk: dict[str, Any]) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO prefix_breaks (ts, endpoint, byte_offset, cause, lost_tokens_est, prev_snippet, curr_snippet, fix_hint)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    time.time(),
                    endpoint,
                    int(brk["byte_offset"]),
                    redact_text(str(brk["cause"] or "")),
                    int(brk["lost_tokens_est"]),
                    redact_text(str(brk["prev_snippet"] or ""))[:200],
                    redact_text(str(brk["curr_snippet"] or ""))[:200],
                    redact_text(str(brk["fix_hint"] or ""))[:240],
                ),
            )
            self._conn.commit()

    def summary(self) -> dict[str, Any]:
        with self._lock:
            row = self._conn.execute(
                "SELECT COUNT(*) AS entries, COALESCE(SUM(hits), 0) AS hits, COALESCE(SUM(saved_tokens_est), 0) AS saved_tokens FROM cache_entries"
            ).fetchone()
            breaks = self._conn.execute(
                "SELECT ts, endpoint, byte_offset, cause, lost_tokens_est, prev_snippet, curr_snippet, fix_hint FROM prefix_breaks ORDER BY id DESC LIMIT 20"
            ).fetchall()
        return {
            "cached_entries": int(row["entries"]),
            "db_hits": int(row["hits"]),
            "db_saved_tokens_est": int(row["saved_tokens"]),
            "prefix_breaks": [dict(b) for b in breaks],
        }

    def close(self) -> None:
        with self._lock:
            self._conn.close()


def _extract_response_tokens(resp_obj: dict[str, Any], req_payload: dict[str, Any]) -> tuple[int, int]:
    usage = resp_obj.get("usage")
    if isinstance(usage, dict):
        pt = usage.get("prompt_tokens")
        ct = usage.get("completion_tokens")
        if pt is None:
            pt = usage.get("input_tokens")
        if ct is None:
            ct = usage.get("output_tokens")
        if isinstance(pt, (int, float)) and isinstance(ct, (int, float)):
            return int(pt), int(ct)
    pt_est = estimate_tokens(json.dumps(req_payload, ensure_ascii=False))
    ct_est = estimate_tokens(json.dumps(resp_obj, ensure_ascii=False))
    return pt_est, ct_est


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Block automatic HTTP 301/302/303/307/308 redirects to prevent SSRF and credential leaks."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        return None


class _GatewayRuntime:
    def __init__(self, upstream_url: str, db_path: str | Path, admin_token: str) -> None:
        clean_upstream = str(upstream_url or "").strip().rstrip("/")
        if not clean_upstream or any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in clean_upstream):
            raise ValueError("Invalid upstream URL: empty or contains control/whitespace characters")
        parsed = urllib.parse.urlsplit(clean_upstream)
        if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
            raise ValueError("Upstream URL must use http:// or https:// with an explicit hostname")
        if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
            raise ValueError("Upstream URL must not embed userinfo credentials")
        try:
            _ = parsed.port
        except ValueError as exc:
            raise ValueError("Upstream URL has an invalid port") from exc

        self.upstream_url = clean_upstream
        self.admin_token = admin_token
        self.store = CacheStore(db_path)
        self._lock = threading.Lock()
        self._last_req_by_endpoint: dict[str, dict[str, Any]] = {}
        self.total_requests = 0
        self.hits = 0
        self.misses = 0
        self.bypassed = 0
        self.tool_saved_tokens = 0
        self.tool_saved_chars = 0
        self._is_loopback_upstream = (parsed.hostname or "").lower() in ("127.0.0.1", "localhost")
        self._direct_opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            _NoRedirectHandler,
        )
        self._default_opener = urllib.request.build_opener(_NoRedirectHandler)

    def close(self) -> None:
        self.store.close()

    def forward_upstream(self, path: str, body_bytes: bytes, req_headers: dict[str, str]) -> tuple[int, bytes, str]:
        url = self.upstream_url + path
        fwd_headers = {"Content-Type": "application/json"}
        # Forward auth headers strictly in memory only — never logged or stored
        for hk in ("authorization", "x-api-key", "anthropic-version"):
            val = req_headers.get(hk)
            if val and not any(ch in val for ch in ("\r", "\n", "\x00")):
                fwd_headers[hk] = val
        req = urllib.request.Request(url, data=body_bytes, headers=fwd_headers, method="POST")
        opener = self._direct_opener if self._is_loopback_upstream else self._default_opener
        try:
            with opener.open(req, timeout=60) as resp:
                raw = resp.read(_MAX_UPSTREAM_BYTES + 1)
                if len(raw) > _MAX_UPSTREAM_BYTES:
                    return 502, b'{"ok":false,"error":"upstream_response_too_large"}', "application/json"
                return int(resp.status), raw, resp.headers.get("Content-Type", "application/json")
        except urllib.error.HTTPError as err:
            raw_err = err.read(_MAX_UPSTREAM_BYTES + 1) if err.fp is not None else b""
            if len(raw_err) > _MAX_UPSTREAM_BYTES:
                return 502, b'{"ok":false,"error":"upstream_response_too_large"}', "application/json"
            return int(err.code), raw_err, err.headers.get("Content-Type", "application/json")
        except (urllib.error.URLError, TimeoutError, socket.timeout, OSError):
            return 502, b'{"ok":false,"error":"upstream_unreachable"}', "application/json"


class PromptCacheGatewayServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        upstream_url: str,
        *,
        host: str = "127.0.0.1",
        port: int = 0,
        db_path: str | Path = "state/cache.db",
        admin_token: str | None = None,
        request_timeout: float = 15.0,
    ) -> None:
        if host not in ("127.0.0.1", "localhost"):
            raise ValueError("Gateway must bind loopback only (127.0.0.1 or localhost)")
        self.request_timeout = max(0.2, float(request_timeout))
        self.admin_token = admin_token or secrets.token_hex(16)
        self.runtime = _GatewayRuntime(upstream_url, db_path, self.admin_token)
        super().__init__((host, int(port)), self._make_handler())

    def handle_error(self, request: Any, client_address: Any) -> None:
        # Suppress default traceback printing so local user paths / headers never leak to stderr
        return

    def server_close(self) -> None:
        self.runtime.close()
        super().server_close()

    def _make_handler(self) -> type[http.server.BaseHTTPRequestHandler]:
        rt = self.runtime
        srv = self

        class Handler(http.server.BaseHTTPRequestHandler):
            timeout = srv.request_timeout

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return  # Silent — never emit request headers or tokens

            def _send_json(
                self,
                code: int,
                obj: dict[str, Any],
                extra_headers: dict[str, str] | None = None,
                *,
                close: bool = False,
            ) -> None:
                data = json.dumps(_sanitize_json_obj(obj), ensure_ascii=False).encode("utf-8", errors="replace")
                self.send_response(code)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(data)))
                self.send_header("X-Content-Type-Options", "nosniff")
                if close:
                    self.send_header("Connection", "close")
                    self.close_connection = True
                if extra_headers:
                    for hk, hv in extra_headers.items():
                        self.send_header(hk, hv)
                self.end_headers()
                self.wfile.write(data)

            def _check_l7_shield(self) -> bool:
                """Enforce loopback Host, Origin, and Sec-Fetch-Site guards against DNS rebinding / CSRF."""
                host_values = self.headers.get_all("Host") or []
                if len(host_values) != 1:
                    self._send_json(403, {"ok": False, "error": "host_not_allowed"}, close=True)
                    return False
                host_hdr = host_values[0].strip().lower()
                allowed_hosts = {
                    "127.0.0.1",
                    "localhost",
                    f"127.0.0.1:{srv.server_port}",
                    f"localhost:{srv.server_port}",
                }
                if host_hdr not in allowed_hosts:
                    self._send_json(403, {"ok": False, "error": "host_not_allowed"}, close=True)
                    return False

                origin_hdr = self.headers.get("Origin")
                if origin_hdr is not None:
                    allowed_origins = {
                        "http://127.0.0.1",
                        "http://localhost",
                        f"http://127.0.0.1:{srv.server_port}",
                        f"http://localhost:{srv.server_port}",
                    }
                    if origin_hdr.strip().lower() not in allowed_origins:
                        self._send_json(403, {"ok": False, "error": "cross_origin_blocked"}, close=True)
                        return False

                sfs = (self.headers.get("Sec-Fetch-Site") or "").strip().lower()
                if sfs and sfs not in ("same-origin", "none"):
                    self._send_json(403, {"ok": False, "error": "cross_site_blocked"}, close=True)
                    return False
                return True

            def do_OPTIONS(self) -> None:
                if not self._check_l7_shield():
                    return
                self._send_json(204, {"ok": True})

            def do_GET(self) -> None:
                if not self._check_l7_shield():
                    return
                parsed = urllib.parse.urlparse(self.path)
                if parsed.path == "/health":
                    self._send_json(200, {"ok": True, "port": int(srv.server_port)})
                    return
                if parsed.path == "/stats":
                    tok = self.headers.get("X-Admin-Token") or ""
                    tok_bytes = tok.encode("utf-8", errors="surrogateescape")
                    expected_bytes = rt.admin_token.encode("utf-8", errors="surrogateescape")
                    if not tok or not hmac.compare_digest(tok_bytes, expected_bytes):
                        self._send_json(401, {"ok": False, "error": "unauthorized"})
                        return
                    db_sum = rt.store.summary()
                    with rt._lock:
                        total = rt.total_requests
                        hits = rt.hits
                        misses = rt.misses
                        bypassed = rt.bypassed
                        t_tok = rt.tool_saved_tokens
                        t_ch = rt.tool_saved_chars
                    hit_rate = round((hits / total * 100.0), 2) if total > 0 else 0.0
                    self._send_json(
                        200,
                        {
                            "ok": True,
                            "total_requests": total,
                            "hits": hits,
                            "misses": misses,
                            "bypassed": bypassed,
                            "hit_rate_pct": hit_rate,
                            "tool_saved_chars": t_ch,
                            "tool_saved_tokens_est": t_tok,
                            **db_sum,
                        },
                    )
                    return
                self._send_json(404, {"ok": False, "error": "not_found"})

            def do_POST(self) -> None:
                if not self._check_l7_shield():
                    return
                parsed = urllib.parse.urlparse(self.path)
                if parsed.path not in ("/v1/chat/completions", "/v1/messages"):
                    self._send_json(404, {"ok": False, "error": "not_found"})
                    return
                if self.headers.get("Transfer-Encoding") is not None:
                    self._send_json(400, {"ok": False, "error": "transfer_encoding_unsupported"}, close=True)
                    return
                cl_values = self.headers.get_all("Content-Length") or []
                if len(cl_values) != 1:
                    self._send_json(400, {"ok": False, "error": "invalid_content_length"}, close=True)
                    return
                try:
                    clen = int(cl_values[0].strip())
                except ValueError:
                    self._send_json(400, {"ok": False, "error": "invalid_content_length"}, close=True)
                    return
                if clen <= 0 or clen > _MAX_BODY_BYTES:
                    self._send_json(
                        413 if clen > _MAX_BODY_BYTES else 400,
                        {"ok": False, "error": "invalid_body_size"},
                        close=True,
                    )
                    return
                try:
                    raw_body = self.rfile.read(clen)
                except (TimeoutError, socket.timeout):
                    self._send_json(408, {"ok": False, "error": "request_timeout"}, close=True)
                    return
                if len(raw_body) != clen:
                    self._send_json(400, {"ok": False, "error": "truncated_body"}, close=True)
                    return
                try:
                    raw_payload = json.loads(raw_body.decode("utf-8"))
                    if not isinstance(raw_payload, dict):
                        raise ValueError("object expected")
                    payload = _sanitize_json_obj(raw_payload)
                except Exception:
                    self._send_json(400, {"ok": False, "error": "invalid_json"}, close=True)
                    return

                # Compress tool outputs & canonicalize
                comp_payload, comp_stats = compress_request_tool_outputs(payload)
                canon = canonicalize_request(comp_payload)

                auth_hdr = (self.headers.get("Authorization") or "").strip()
                api_key_hdr = (self.headers.get("x-api-key") or "").strip()
                if auth_hdr or api_key_hdr:
                    auth_scope = hashlib.sha256(
                        b"auth:"
                        + auth_hdr.encode("utf-8", errors="surrogateescape")
                        + b"\x00key:"
                        + api_key_hdr.encode("utf-8", errors="surrogateescape")
                    ).hexdigest()
                else:
                    auth_scope = ""

                key_bytes = json.dumps(
                    {"auth_scope": auth_scope, "endpoint": parsed.path, "request": canon},
                    sort_keys=True,
                    ensure_ascii=False,
                    separators=(",", ":"),
                ).encode("utf-8", errors="replace")
                cache_key = hashlib.sha256(key_bytes).hexdigest()
                fwd_bytes = json.dumps(canon, ensure_ascii=False, separators=(",", ":")).encode(
                    "utf-8", errors="replace"
                )

                # Diagnose prefix break against previous request on this endpoint
                with rt._lock:
                    rt.total_requests += 1
                    rt.tool_saved_chars += comp_stats["saved_chars"]
                    rt.tool_saved_tokens += comp_stats["saved_tokens_est"]
                    prev = rt._last_req_by_endpoint.get(parsed.path)
                    rt._last_req_by_endpoint[parsed.path] = canon
                if prev is not None:
                    brk = diagnose_prefix_break(prev, canon)
                    if brk["broken"]:
                        rt.store.record_prefix_break(parsed.path, brk)

                temp_raw = payload.get("temperature", 0.0)
                try:
                    temp = 0.0 if temp_raw is None else float(temp_raw)
                except (TypeError, ValueError):
                    temp = 1.0
                stream = bool(payload.get("stream", False))
                cacheable = (temp <= 0.1) and (not stream)

                if cacheable:
                    cached = rt.store.get(cache_key)
                    if cached is not None:
                        with rt._lock:
                            rt.hits += 1
                        self._send_json(200, cached, {"X-Local-Cache": "HIT"})
                        return

                fwd_headers = {k.lower(): v for k, v in self.headers.items()}
                status, up_bytes, ctype = rt.forward_upstream(parsed.path, fwd_bytes, fwd_headers)

                if cacheable and status == 200:
                    try:
                        resp_obj = _sanitize_json_obj(json.loads(up_bytes.decode("utf-8")))
                        if isinstance(resp_obj, dict):
                            pt, ct = _extract_response_tokens(resp_obj, canon)
                            rt.store.put(cache_key, parsed.path, str(payload.get("model") or ""), resp_obj, pt, ct)
                    except Exception:
                        pass

                with rt._lock:
                    if cacheable:
                        rt.misses += 1
                    else:
                        rt.bypassed += 1

                self.send_response(status)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(up_bytes)))
                self.send_header("X-Local-Cache", "MISS" if cacheable else "BYPASS")
                self.end_headers()
                self.wfile.write(up_bytes)

        return Handler


# ---------------------------------------------------------------------------
# 4. Read-only transcript analyzer & dark slate-blue HTML report
# ---------------------------------------------------------------------------

def _discover_recent_transcripts(max_files: int = 3) -> list[Path]:
    appdata = os.environ.get("APPDATA") or ""
    if not appdata:
        return []
    base = Path(appdata) / "orca" / "agy-sessions"
    if not base.is_dir():
        return []
    found: list[tuple[float, Path]] = []
    for p in base.rglob("transcript.jsonl"):
        try:
            st = p.stat()
            if st.st_size > 0:
                found.append((st.st_mtime, p))
        except OSError:
            continue
    found.sort(key=lambda pair: pair[0], reverse=True)
    return [p for _, p in found[: max(1, int(max_files))]]


def _extract_large_strings(obj: Any, *, min_len: int = 300) -> list[str]:
    hits: list[str] = []
    if isinstance(obj, str):
        if len(obj) >= min_len:
            hits.append(obj)
    elif isinstance(obj, list):
        for item in obj:
            hits.extend(_extract_large_strings(item, min_len=min_len))
    elif isinstance(obj, dict):
        for k, v in obj.items():
            if str(k).lower() in _SENSITIVE_KEYS:
                continue
            if str(k).lower() in ("output", "content", "result", "stdout", "stderr", "response", "text", "tool_response"):
                hits.extend(_extract_large_strings(v, min_len=min_len))
            elif isinstance(v, (dict, list)):
                hits.extend(_extract_large_strings(v, min_len=min_len))
    return hits


def analyze_transcripts(
    paths: Sequence[str | Path] | None = None,
    *,
    max_files: int = 3,
    min_chars: int = 300,
) -> dict[str, Any]:
    """Read-only simulation of tool-output compression and prefix breaks on transcript.jsonl files."""
    t0 = time.perf_counter()
    targets = [Path(p) for p in paths] if paths else _discover_recent_transcripts(max_files=max_files)
    file_summaries: list[dict[str, Any]] = []
    top_savings: list[dict[str, Any]] = []
    corrupt_lines = 0
    total_blocks = 0
    raw_chars_total = 0
    comp_chars_total = 0
    raw_tok_total = 0
    comp_tok_total = 0
    total_ansi = 0
    total_cr = 0
    total_dups = 0

    for fp in targets:
        if not fp.is_file():
            continue
        f_lines = 0
        f_blocks = 0
        f_raw = 0
        f_comp = 0
        f_raw_tok = 0
        f_comp_tok = 0
        with open(fp, "r", encoding="utf-8", errors="replace") as fh:
            for line_no, raw_line in enumerate(fh, 1):
                line = raw_line.strip()
                if not line:
                    continue
                f_lines += 1
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError:
                    corrupt_lines += 1
                    continue
                for s in _extract_large_strings(rec, min_len=min_chars):
                    safe_s = redact_text(s)
                    res = compress_tool_output(safe_s)
                    f_blocks += 1
                    total_blocks += 1
                    f_raw += res["raw_chars"]
                    f_comp += res["compressed_chars"]
                    f_raw_tok += res["raw_tokens_est"]
                    f_comp_tok += res["compressed_tokens_est"]
                    total_ansi += res["ansi_stripped"]
                    total_cr += res["cr_frames_stripped"]
                    total_dups += res["dup_lines_collapsed"]
                    if res["saved_chars"] >= 100:
                        top_savings.append({
                            "file": redact_text(fp.name),
                            "line": line_no,
                            "raw_chars": res["raw_chars"],
                            "compressed_chars": res["compressed_chars"],
                            "saved_tokens_est": res["saved_tokens_est"],
                            "saved_pct": res["saved_pct"],
                            "critical_lines_kept": res["critical_lines_kept"],
                            "preview": redact_text(safe_s[:90].replace("\n", " ")),
                        })
        raw_chars_total += f_raw
        comp_chars_total += f_comp
        raw_tok_total += f_raw_tok
        comp_tok_total += f_comp_tok
        file_summaries.append({
            "path": redact_text(str(fp)),
            "lines": f_lines,
            "blocks": f_blocks,
            "raw_tokens_est": f_raw_tok,
            "compressed_tokens_est": f_comp_tok,
            "saved_tokens_est": max(0, f_raw_tok - f_comp_tok),
            "saved_pct": round((f_raw - f_comp) / f_raw * 100.0, 2) if f_raw > 0 else 0.0,
        })

    top_savings.sort(key=lambda x: x["saved_tokens_est"], reverse=True)
    saved_chars_total = max(0, raw_chars_total - comp_chars_total)
    saved_tok_total = max(0, raw_tok_total - comp_tok_total)
    saved_pct = round(saved_chars_total / raw_chars_total * 100.0, 2) if raw_chars_total > 0 else 0.0

    return redact_obj({
        "ok": True,
        "schema": "prompt-cache-gw.audit/v1",
        "read_only": True,
        "generated_at": _dt.datetime.now(_dt.timezone(_dt.timedelta(hours=8))).isoformat(timespec="seconds"),
        "files_scanned": len(file_summaries),
        "corrupt_lines_skipped": corrupt_lines,
        "total_blocks": total_blocks,
        "raw_chars": raw_chars_total,
        "compressed_chars": comp_chars_total,
        "saved_chars": saved_chars_total,
        "raw_tokens_est": raw_tok_total,
        "compressed_tokens_est": comp_tok_total,
        "saved_tokens_est": saved_tok_total,
        "saved_pct": saved_pct,
        "ansi_stripped": total_ansi,
        "cr_frames_stripped": total_cr,
        "dup_lines_collapsed": total_dups,
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        "files": file_summaries,
        "top_savings": top_savings[:20],
    })


def render_audit_html(report: dict[str, Any]) -> str:
    """Render slate-blue offline cache & entropy compression audit HTML report."""
    esc = html.escape
    raw_t = int(report.get("raw_tokens_est", 0))
    comp_t = int(report.get("compressed_tokens_est", 0))
    max_t = max(1, raw_t)
    w_raw = 360.0
    w_comp = max(2.0 if comp_t > 0 else 0.0, (comp_t / max_t) * 360.0)

    rows = []
    for item in report.get("top_savings", []):
        rows.append(
            f"<tr>"
            f"<td>{esc(str(item['file']))}:{int(item['line'])}</td>"
            f"<td class=\"num\">{int(item['raw_chars'])}</td>"
            f"<td class=\"num\">{int(item['compressed_chars'])}</td>"
            f"<td class=\"num ok\">-{int(item['saved_tokens_est'])} ({float(item['saved_pct']):.1f}%)</td>"
            f"<td class=\"num\">{int(item['critical_lines_kept'])}</td>"
            f"<td class=\"mono\">{esc(str(item['preview']))}</td>"
            f"</tr>"
        )

    return f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Prompt Cache GW · 压缩与前缀体检报告</title>
<style>
  body {{ margin: 0; padding: 24px; background: #0f172a; color: #e2e8f0; font-family: "Microsoft YaHei", "Segoe UI", system-ui, sans-serif; }}
  .wrap {{ max-width: 1240px; margin: 0 auto; display: flex; flex-direction: column; gap: 18px; }}
  .panel {{ background: #162033; border: 1px solid #334155; border-radius: 12px; padding: 16px; }}
  h1 {{ margin: 0 0 6px 0; font-size: 21px; }}
  h2 {{ margin: 0 0 12px 0; font-size: 16px; }}
  .sub {{ color: #94a3b8; font-size: 13px; }}
  .kpis {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 12px; }}
  .kpi {{ background: #1e293b; border: 1px solid #334155; border-radius: 10px; padding: 12px 14px; }}
  .kpi .k {{ color: #94a3b8; font-size: 12px; }}
  .kpi .v {{ font-size: 22px; font-weight: 700; margin-top: 4px; }}
  .ok {{ color: #34d399; font-weight: 600; }}
  .bar-row {{ display: flex; align-items: center; gap: 12px; margin-bottom: 10px; font-size: 13px; }}
  .bar-label {{ width: 96px; flex-shrink: 0; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 12px; }}
  th, td {{ padding: 8px 10px; border-bottom: 1px solid #334155; text-align: left; vertical-align: top; }}
  th {{ background: #1e293b; color: #94a3b8; }}
  .num {{ text-align: right; white-space: nowrap; font-variant-numeric: tabular-nums; }}
  .mono {{ font-family: Consolas, Menlo, monospace; max-width: 340px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }}
</style>
</head>
<body>
<div class="wrap">
  <div class="panel">
    <h1>Prompt Cache GW · 离线工具输出熵压缩体检</h1>
    <div class="sub">扫描文件：{int(report.get('files_scanned', 0))} · 生成：{esc(str(report.get('generated_at', '')))} · 耗时：{float(report.get('elapsed_ms', 0.0)):.1f} ms · 只读零修改 &amp; 零密钥落盘</div>
  </div>
  <div class="kpis">
    <div class="kpi"><div class="k">评估文本块</div><div class="v">{int(report.get('total_blocks', 0))}</div></div>
    <div class="kpi"><div class="k">原始估算 Token</div><div class="v">{raw_t:,}</div></div>
    <div class="kpi"><div class="k">压缩后估算 Token</div><div class="v">{comp_t:,}</div></div>
    <div class="kpi"><div class="k">可省 Token（节省率）</div><div class="v ok">{int(report.get('saved_tokens_est', 0)):,} ({float(report.get('saved_pct', 0.0)):.1f}%)</div></div>
  </div>
  <div class="panel">
    <h2>压缩前后估算 Token 对比</h2>
    <div class="bar-row"><span class="bar-label">压缩前</span><svg width="360" height="16" viewBox="0 0 360 16"><rect x="0" y="2" width="360" height="12" rx="6" fill="#0f172a"/><rect x="0" y="2" width="{w_raw:.1f}" height="12" rx="6" fill="#38bdf8"/></svg><span>{raw_t:,} tokens</span></div>
    <div class="bar-row"><span class="bar-label">压缩后</span><svg width="360" height="16" viewBox="0 0 360 16"><rect x="0" y="2" width="360" height="12" rx="6" fill="#0f172a"/><rect x="0" y="2" width="{w_comp:.1f}" height="12" rx="6" fill="#34d399"/></svg><span>{comp_t:,} tokens</span></div>
  </div>
  <div class="panel">
    <h2>Top 节省样本（已脱敏）</h2>
    <table>
      <thead><tr><th>来源</th><th class="num">原字符</th><th class="num">压缩字符</th><th class="num">节省 Token</th><th class="num">保真报错行</th><th>脱敏预览</th></tr></thead>
      <tbody>{"".join(rows) or '<tr><td colspan="6">无高熵可压缩文本块</td></tr>'}</tbody>
    </table>
  </div>
</div>
</body>
</html>
"""


def run_bench() -> dict[str, Any]:
    sample = "\n".join(
        [f"\x1b[32m[INFO] tick={i}\x1b[0m" for i in range(120)]
        + ["progress 10%\rprogress 50%\rprogress 100% done"]
        + ["RETRY connection reset"] * 40
        + ["ERROR: assertion failed in core_module.py:42"]
    )
    t0 = time.perf_counter()
    res = compress_tool_output(sample)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return {
        "ok": True,
        "elapsed_ms": round(elapsed_ms, 3),
        "raw_chars": res["raw_chars"],
        "compressed_chars": res["compressed_chars"],
        "saved_pct": res["saved_pct"],
        "saved_tokens_est": res["saved_tokens_est"],
        "error_preserved": "ERROR: assertion failed" in res["text"],
    }


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="prompt_cache_gw", description="Local cache, entropy compressor & prefix-break diagnostic gateway.")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    pa = sub.add_parser("analyze-logs", help="Read-only compression audit on recent transcript.jsonl logs.")
    pa.add_argument("--path", action="append", default=None, help="Explicit transcript.jsonl path(s).")
    pa.add_argument("--max-files", type=int, default=3)
    pa.add_argument("--min-chars", type=int, default=300)
    pa.add_argument("--html", default=None)
    pa.add_argument("--json-out", default=None)
    pa.add_argument("--json", action="store_true")

    pb = sub.add_parser("bench", help="Run synthetic compression benchmark.")
    pb.add_argument("--json", action="store_true")

    ps = sub.add_parser("serve", help="Run on-demand loopback-only cache gateway.")
    ps.add_argument("--upstream", required=True, help="Upstream OpenAI/Anthropic base URL.")
    ps.add_argument("--port", type=int, default=0)
    ps.add_argument("--db", default="state/cache.db")
    ps.add_argument("--admin-token-env", default="PROMPT_CACHE_GW_ADMIN_TOKEN")
    return p


def main(argv: Sequence[str] | None = None) -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.cmd == "bench":
        res = run_bench()
        print(json.dumps(res, ensure_ascii=False, indent=2) if args.json else f"saved={res['saved_pct']}% elapsed_ms={res['elapsed_ms']}")
        return 0
    if args.cmd == "analyze-logs":
        rep = analyze_transcripts(args.path, max_files=args.max_files, min_chars=args.min_chars)
        if args.html:
            _atomic_write_text(Path(args.html), render_audit_html(rep))
        if args.json_out:
            _atomic_write_text(Path(args.json_out), json.dumps(rep, ensure_ascii=False, indent=2) + "\n")
        if args.json:
            print(json.dumps(rep, ensure_ascii=False, indent=2))
        else:
            print(f"files={rep['files_scanned']} blocks={rep['total_blocks']} raw_tok={rep['raw_tokens_est']} comp_tok={rep['compressed_tokens_est']} saved={rep['saved_tokens_est']} ({rep['saved_pct']}%)")
        return 0
    if args.cmd == "serve":
        tok = os.environ.get(args.admin_token_env) or None
        srv = PromptCacheGatewayServer(args.upstream, host="127.0.0.1", port=args.port, db_path=args.db, admin_token=tok)
        print(json.dumps({"ok": True, "host": "127.0.0.1", "port": srv.server_port}), flush=True)
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            srv.server_close()
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
