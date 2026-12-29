#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Offline unit & loopback HTTP integration tests for prompt_cache_gw.py (18 tests)."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import http.server
import io
import json
import sqlite3
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from contextlib import redirect_stdout
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import prompt_cache_gw as gw


class _MockUpstream(http.server.BaseHTTPRequestHandler):
    calls = 0
    last_auth = ""

    def log_message(self, format, *args):  # noqa: A002
        return

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or "0")
        raw = self.rfile.read(n)
        type(self).calls += 1
        type(self).last_auth = self.headers.get("Authorization") or self.headers.get("x-api-key") or ""
        if self.path == "/v1/chat/completions":
            resp = {
                "id": f"chatcmpl-{type(self).calls}",
                "model": "mock-model",
                "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok-openai"}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 120, "completion_tokens": 30},
            }
        else:
            resp = {
                "id": f"msg-{type(self).calls}",
                "model": "mock-claude",
                "content": [{"type": "text", "text": "ok-anthropic"}],
                "usage": {"input_tokens": 100, "output_tokens": 25},
            }
        body = json.dumps(resp).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class TestPromptCacheGW(unittest.TestCase):
    def setUp(self) -> None:
        self.td = tempfile.TemporaryDirectory()
        self.root = Path(self.td.name)

    def tearDown(self) -> None:
        self.td.cleanup()

    def test_01_strip_ansi_and_cr_progress_frames(self) -> None:
        raw = "\x1b[32mOK\x1b[0m\n10%\r50%\r100% finished\n"
        res = gw.compress_tool_output(raw)
        self.assertNotIn("\x1b[", res["text"])
        self.assertIn("100% finished", res["text"])
        self.assertNotIn("10%", res["text"])
        self.assertGreaterEqual(res["ansi_stripped"], 2)
        self.assertGreaterEqual(res["cr_frames_stripped"], 2)

    def test_02_collapse_consecutive_duplicate_lines(self) -> None:
        lines = ["start"] + ["RETRY timeout"] * 12 + ["end"]
        res = gw.compress_tool_output("\n".join(lines))
        self.assertIn("[×12 identical lines collapsed]", res["text"])
        self.assertEqual(res["dup_lines_collapsed"], 10)
        self.assertGreater(res["saved_pct"], 50.0)

    def test_03_truncation_preserves_critical_error_lines(self) -> None:
        middle = [f"INFO step {i}: processing item {i}" for i in range(300)]
        middle[150] = "ERROR: database schema mismatch at line 99"
        middle[151] = "Traceback (most recent call last):"
        middle[152] = "FAIL: test_schema_sync"
        res = gw.compress_tool_output("\n".join(middle), max_lines=80, max_chars=2500)
        self.assertTrue(res["truncated"])
        self.assertIn("ERROR: database schema mismatch", res["text"])
        self.assertIn("Traceback (most recent call last):", res["text"])
        self.assertIn("FAIL: test_schema_sync", res["text"])
        self.assertGreater(res["saved_pct"], 40.0)

    def test_04_compress_empty_and_short_identity(self) -> None:
        self.assertEqual(gw.compress_tool_output("")["text"], "")
        short = "all good"
        r = gw.compress_tool_output(short)
        self.assertEqual(r["text"], short)
        self.assertEqual(r["saved_chars"], 0)

    def test_05_canonicalize_request_sorts_tools_and_strips_trailing_ws(self) -> None:
        p1 = {"system": "hi   \n", "tools": [{"name": "b", "x": 1, "a": 2}, {"name": "a"}]}
        p2 = {"system": "hi", "tools": [{"name": "a"}, {"a": 2, "name": "b", "x": 1}]}
        self.assertEqual(
            json.dumps(gw.canonicalize_request(p1), sort_keys=True),
            json.dumps(gw.canonicalize_request(p2), sort_keys=True),
        )

    def test_06_diagnose_prefix_break_append_only_is_not_break(self) -> None:
        p1 = {"system": "sys", "messages": [{"role": "user", "content": "hi"}]}
        p2 = {"system": "sys", "messages": [{"role": "user", "content": "hi"}, {"role": "assistant", "content": "hello"}, {"role": "user", "content": "next"}]}
        res = gw.diagnose_prefix_break(p1, p2)
        self.assertFalse(res["broken"])
        self.assertEqual(res["lost_tokens_est"], 0)

    def test_07_diagnose_prefix_break_detects_timestamp_in_system(self) -> None:
        p1 = {"system": "Time: 2026-12-29T18:00:01Z\n" + ("stable rule " * 200), "messages": [{"role": "user", "content": "a"}]}
        p2 = {"system": "Time: 2026-12-29T18:00:05Z\n" + ("stable rule " * 200), "messages": [{"role": "user", "content": "a"}]}
        res = gw.diagnose_prefix_break(p1, p2)
        self.assertTrue(res["broken"])
        self.assertEqual(res["cause"], "timestamp_in_prefix")
        self.assertGreater(res["byte_offset"], 0)
        self.assertGreater(res["lost_tokens_est"], 300)

    def test_08_diagnose_prefix_break_detects_uuid_mutation(self) -> None:
        p1 = {"system": "req=11111111-2222-3333-4444-555555555555 rules", "messages": []}
        p2 = {"system": "req=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee rules", "messages": []}
        res = gw.diagnose_prefix_break(p1, p2)
        self.assertTrue(res["broken"])
        self.assertEqual(res["cause"], "uuid_in_prefix")

    def test_09_diagnose_prefix_break_tools_schema_mutation(self) -> None:
        p1 = {"system": "s", "tools": [{"name": "t1", "desc": "v1"}], "messages": []}
        p2 = {"system": "s", "tools": [{"name": "t1", "desc": "v2"}], "messages": []}
        res = gw.diagnose_prefix_break(p1, p2)
        self.assertTrue(res["broken"])
        self.assertEqual(res["cause"], "tools_schema_mutation")

    def test_10_redact_text_strips_all_secret_types_and_emails(self) -> None:
        sk_tok = "sk-" + "a1b2c3d4e5f6g7h8i9j0"
        gh_tok = "ghp_" + "1234567890abcdefghij"
        az_tok = "AIza" + "SyAbcdefghijklmnopqrstuvwxyz123"
        em = "@".join(["person", "example.org"])
        txt = f"Bearer mysecret12345 {sk_tok} {gh_tok} {az_tok} {em}"
        out = gw.redact_text(txt)
        for leak in ("mysecret12345", sk_tok, gh_tok, az_tok, em):
            self.assertNotIn(leak, out)

    def _start_servers(self):
        _MockUpstream.calls = 0
        _MockUpstream.last_auth = ""
        up = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _MockUpstream)
        up_t = threading.Thread(target=up.serve_forever, daemon=True)
        up_t.start()
        db_p = self.root / "cache.db"
        gws = gw.PromptCacheGatewayServer(
            f"http://127.0.0.1:{up.server_port}",
            host="127.0.0.1",
            port=0,
            db_path=db_p,
            admin_token="adm-test-secret",
        )
        gw_t = threading.Thread(target=gws.serve_forever, daemon=True)
        gw_t.start()
        return up, up_t, gws, gw_t, db_p

    def _stop_servers(self, up, up_t, gws, gw_t) -> None:
        gws.shutdown()
        gws.server_close()
        gw_t.join(timeout=3)
        up.shutdown()
        up.server_close()
        up_t.join(timeout=3)

    def _http(self, port: int, method: str, path: str, body: dict | None = None, headers: dict | None = None):
        data = json.dumps(body).encode("utf-8") if body is not None else None
        hdrs = {"Content-Type": "application/json"} if data is not None else {}
        if headers:
            hdrs.update(headers)
        req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=data, headers=hdrs, method=method)
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                return r.status, r.read(), {k.lower(): v for k, v in r.headers.items()}
        except urllib.error.HTTPError as e:
            return e.code, e.read(), {k.lower(): v for k, v in e.headers.items()}

    def test_11_gateway_health_and_stats_auth(self) -> None:
        up, up_t, gws, gw_t, _ = self._start_servers()
        try:
            c1, b1, _ = self._http(gws.server_port, "GET", "/health")
            self.assertEqual(c1, 200)
            self.assertTrue(json.loads(b1)["ok"])

            c2, _, _ = self._http(gws.server_port, "GET", "/stats")
            self.assertEqual(c2, 401)

            c3, b3, _ = self._http(gws.server_port, "GET", "/stats", headers={"X-Admin-Token": "adm-test-secret"})
            self.assertEqual(c3, 200)
            self.assertTrue(json.loads(b3)["ok"])
        finally:
            self._stop_servers(up, up_t, gws, gw_t)

    def test_12_gateway_cache_miss_then_hit_and_temp_bypass(self) -> None:
        up, up_t, gws, gw_t, _ = self._start_servers()
        try:
            pl = {"model": "m", "temperature": 0.0, "messages": [{"role": "user", "content": "ping"}]}
            c1, _, h1 = self._http(gws.server_port, "POST", "/v1/chat/completions", pl)
            c2, _, h2 = self._http(gws.server_port, "POST", "/v1/chat/completions", pl)
            self.assertEqual(c1, 200)
            self.assertEqual(c2, 200)
            self.assertEqual(h1.get("x-local-cache"), "MISS")
            self.assertEqual(h2.get("x-local-cache"), "HIT")
            self.assertEqual(_MockUpstream.calls, 1)

            # High temperature bypasses cache
            pl_hot = {"model": "m", "temperature": 0.8, "messages": [{"role": "user", "content": "ping"}]}
            _, _, h3 = self._http(gws.server_port, "POST", "/v1/chat/completions", pl_hot)
            self.assertEqual(h3.get("x-local-cache"), "BYPASS")
            self.assertEqual(_MockUpstream.calls, 2)
        finally:
            self._stop_servers(up, up_t, gws, gw_t)

    def test_13_gateway_anthropic_route_and_secret_never_persisted(self) -> None:
        up, up_t, gws, gw_t, db_p = self._start_servers()
        secret_key = "sk-" + "live9999999999secretkey"
        try:
            pl = {"model": "claude", "temperature": 0.0, "system": "hi", "messages": [{"role": "user", "content": "hello"}]}
            c1, b1, h1 = self._http(
                gws.server_port,
                "POST",
                "/v1/messages",
                pl,
                headers={"x-api-key": secret_key, "anthropic-version": "2023-06-01"},
            )
            self.assertEqual(c1, 200)
            self.assertEqual(h1.get("x-local-cache"), "MISS")
            self.assertEqual(_MockUpstream.last_auth, secret_key)
            self.assertIn("ok-anthropic", b1.decode("utf-8"))

            # Verify SQLite DB contains ZERO trace of the secret key
            raw_db = db_p.read_bytes()
            self.assertNotIn(secret_key.encode("utf-8"), raw_db)
        finally:
            self._stop_servers(up, up_t, gws, gw_t)

    def test_14_gateway_records_prefix_break_in_stats(self) -> None:
        up, up_t, gws, gw_t, _ = self._start_servers()
        try:
            self._http(gws.server_port, "POST", "/v1/messages", {"system": "Time: 2026-12-29T10:00:00Z", "messages": [{"role": "user", "content": "q"}]})
            self._http(gws.server_port, "POST", "/v1/messages", {"system": "Time: 2026-12-29T10:05:00Z", "messages": [{"role": "user", "content": "q"}]})
            _, b, _ = self._http(gws.server_port, "GET", "/stats", headers={"X-Admin-Token": "adm-test-secret"})
            stats = json.loads(b)
            self.assertGreaterEqual(len(stats["prefix_breaks"]), 1)
            self.assertEqual(stats["prefix_breaks"][0]["cause"], "timestamp_in_prefix")
        finally:
            self._stop_servers(up, up_t, gws, gw_t)

    def test_15_analyze_transcripts_skips_corrupt_lines(self) -> None:
        tf = self.root / "transcript.jsonl"
        noisy = "\n".join(["LOG line repeated"] * 30 + ["ERROR: something broke"])
        tf.write_text(
            "{not valid json\n" + json.dumps({"output": noisy}) + "\n",
            encoding="utf-8",
        )
        rep = gw.analyze_transcripts([tf], min_chars=100)
        self.assertTrue(rep["ok"])
        self.assertEqual(rep["corrupt_lines_skipped"], 1)
        self.assertEqual(rep["total_blocks"], 1)
        self.assertGreater(rep["saved_tokens_est"], 0)

    def test_16_audit_html_hygiene_and_xss_escape(self) -> None:
        rep = {
            "files_scanned": 1,
            "generated_at": "2026-12-29T18:00:00+08:00",
            "elapsed_ms": 1.0,
            "total_blocks": 1,
            "raw_tokens_est": 500,
            "compressed_tokens_est": 120,
            "saved_tokens_est": 380,
            "saved_pct": 76.0,
            "top_savings": [{"file": "<script>x</script>", "line": 1, "raw_chars": 1000, "compressed_chars": 240, "saved_tokens_est": 380, "saved_pct": 76.0, "critical_lines_kept": 1, "preview": "<img src=x onerror=alert(1)>"}],
        }
        doc = gw.render_audit_html(rep)
        low = doc.lower()
        self.assertIn("#0f172a", low)
        self.assertIn("#162033", low)
        self.assertNotIn("#000000", low)
        self.assertNotIn("http://", low)
        self.assertNotIn("https://", low)
        self.assertNotIn("setinterval", low)
        self.assertNotIn("<script>x</script>", doc)
        self.assertNotIn("<img src=x onerror=alert(1)>", doc)

    def test_17_refuse_non_loopback_bind(self) -> None:
        with self.assertRaises(ValueError):
            gw.PromptCacheGatewayServer("http://127.0.0.1:9", host="0.0.0.0", port=0, db_path=self.root / "x.db")

    def test_18_cli_bench_and_analyze_logs(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = gw.main(["bench", "--json"])
        self.assertEqual(rc, 0)
        b = json.loads(buf.getvalue())
        self.assertTrue(b["ok"])
        self.assertTrue(b["error_preserved"])
        self.assertGreater(b["saved_pct"], 50.0)


if __name__ == "__main__":
    unittest.main()
