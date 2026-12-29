#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Offline unit & loopback HTTP integration tests for prompt_cache_gw.py (22 tests)."""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import http.server
import io
import json
import os
import socket
import sqlite3
import subprocess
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

    def _raw_http(self, port: int, payload: bytes, timeout: float = 3.0, *, shutdown_write: bool = False) -> bytes:
        with socket.create_connection(("127.0.0.1", port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(payload)
            if shutdown_write:
                try:
                    sock.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
            chunks: list[bytes] = []
            while True:
                try:
                    data = sock.recv(4096)
                except (TimeoutError, socket.timeout):
                    break
                if not data:
                    break
                chunks.append(data)
            return b"".join(chunks)

    def test_19_non_ascii_and_utf8_admin_token_returns_clean_401(self) -> None:
        up, up_t, gws, gw_t, _ = self._start_servers()
        try:
            for bad_tok in (b"\xff\xfe\x80\x9f-latin1", "中文管理令牌".encode("utf-8"), b""):
                raw = (
                    b"GET /stats HTTP/1.1\r\n"
                    + f"Host: 127.0.0.1:{gws.server_port}\r\n".encode("ascii")
                    + b"X-Admin-Token: "
                    + bad_tok
                    + b"\r\nConnection: close\r\n\r\n"
                )
                resp = self._raw_http(gws.server_port, raw)
                self.assertTrue(resp.startswith(b"HTTP/1.0 401 ") or resp.startswith(b"HTTP/1.1 401 "), resp)
                body_part = resp.split(b"\r\n\r\n", 1)[1]
                self.assertEqual(json.loads(body_part)["error"], "unauthorized")

            # Valid token continues to succeed with 200
            c_ok, b_ok, _ = self._http(gws.server_port, "GET", "/stats", headers={"X-Admin-Token": "adm-test-secret"})
            self.assertEqual(c_ok, 200)
            self.assertTrue(json.loads(b_ok)["ok"])
        finally:
            self._stop_servers(up, up_t, gws, gw_t)

    def test_20_dns_rebinding_cross_origin_and_cross_credential_cache_isolation(self) -> None:
        up, up_t, gws, gw_t, db_p = self._start_servers()
        try:
            body = json.dumps({"model": "m", "temperature": 0.0, "messages": [{"role": "user", "content": "vault"}]}).encode("utf-8")
            # 1. Spoofed Host (DNS rebinding) blocked with 403 across GET, POST, OPTIONS
            for req in (
                b"GET /health HTTP/1.1\r\nHost: evil.example\r\nConnection: close\r\n\r\n",
                b"OPTIONS /stats HTTP/1.1\r\nHost: evil.example\r\nOrigin: http://evil.example\r\nConnection: close\r\n\r\n",
                f"POST /v1/chat/completions HTTP/1.1\r\nHost: evil.example\r\nContent-Type: application/json\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode("ascii") + body,
                f"POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1:{gws.server_port}\r\nOrigin: http://evil.example\r\nContent-Type: text/plain\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode("ascii") + body,
                f"POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1:{gws.server_port}\r\nSec-Fetch-Site: cross-site\r\nContent-Type: text/plain\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode("ascii") + body,
            ):
                resp = self._raw_http(gws.server_port, req)
                self.assertIn(b" 403 ", resp[:24], resp)

            # 2. Authenticated caller A populates cache; unauthenticated caller and caller B must NOT hit A's cache
            pl = {"model": "m", "temperature": 0.0, "messages": [{"role": "user", "content": "isolated-q"}]}
            tok_a = "Bearer " + "sk-" + "alpha1111111111111111"
            tok_b = "Bearer " + "sk-" + "bravo2222222222222222"

            c1, _, h1 = self._http(gws.server_port, "POST", "/v1/chat/completions", pl, headers={"Authorization": tok_a})
            self.assertEqual((c1, h1.get("x-local-cache")), (200, "MISS"))

            # Unauthenticated request must NOT receive caller A's cached response
            c_noauth, _, h_noauth = self._http(gws.server_port, "POST", "/v1/chat/completions", pl)
            self.assertEqual((c_noauth, h_noauth.get("x-local-cache")), (200, "MISS"))

            # Different token B must NOT receive caller A's cached response
            c_b, _, h_b = self._http(gws.server_port, "POST", "/v1/chat/completions", pl, headers={"Authorization": tok_b})
            self.assertEqual((c_b, h_b.get("x-local-cache")), (200, "MISS"))

            # Same token A hits cache cleanly, and raw SQLite file stores zero plaintext secrets
            c_a2, _, h_a2 = self._http(gws.server_port, "POST", "/v1/chat/completions", pl, headers={"Authorization": tok_a})
            self.assertEqual((c_a2, h_a2.get("x-local-cache")), (200, "HIT"))
            raw_db = db_p.read_bytes()
            self.assertNotIn(b"alpha1111111111111111", raw_db)
            self.assertNotIn(b"bravo2222222222222222", raw_db)
        finally:
            self._stop_servers(up, up_t, gws, gw_t)

    def test_21_upstream_302_redirect_ssrf_and_api_key_exfiltration_blocked(self) -> None:
        for bad_url in ("file:///tmp/secret", "ftp://example.org/v1", "http://user:pw@127.0.0.1:9"):
            with self.assertRaises(ValueError):
                gw.PromptCacheGatewayServer(bad_url, host="127.0.0.1", port=0, db_path=self.root / "bad.db")

        victim_hits: list[tuple[str, dict[str, str]]] = []

        class _InternalVictim(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):  # noqa: A002
                return

            def do_GET(self):
                victim_hits.append((self.path, {k.lower(): v for k, v in self.headers.items()}))
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", "17")
                self.end_headers()
                self.wfile.write(b'{"victim":"leak"}')

        vic = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _InternalVictim)
        vic_t = threading.Thread(target=vic.serve_forever, daemon=True)
        vic_t.start()

        class _RedirectingUpstream(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):  # noqa: A002
                return

            def do_POST(self):
                self.send_response(302)
                self.send_header("Location", f"http://127.0.0.1:{vic.server_port}/internal-admin")
                self.send_header("Content-Length", "0")
                self.end_headers()

        redir_up = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _RedirectingUpstream)
        redir_t = threading.Thread(target=redir_up.serve_forever, daemon=True)
        redir_t.start()

        gws = gw.PromptCacheGatewayServer(
            f"http://127.0.0.1:{redir_up.server_port}",
            host="127.0.0.1",
            port=0,
            db_path=self.root / "redir.db",
        )
        gw_t = threading.Thread(target=gws.serve_forever, daemon=True)
        gw_t.start()
        try:
            pl = {"model": "claude", "temperature": 0.0, "messages": [{"role": "user", "content": "hi"}]}
            code, resp_b, _ = self._http(
                gws.server_port,
                "POST",
                "/v1/messages",
                pl,
                headers={"x-api-key": "sk-" + "secretredirect999999"},
            )
            self.assertEqual(code, 302)
            self.assertEqual(victim_hits, [])
            self.assertNotIn(b"victim", resp_b)
        finally:
            self._stop_servers(redir_up, redir_t, gws, gw_t)
            vic.shutdown()
            vic.server_close()
            vic_t.join(timeout=3)

    def test_22_lone_surrogate_json_smuggling_headers_and_stalled_timeout(self) -> None:
        up = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _MockUpstream)
        up_t = threading.Thread(target=up.serve_forever, daemon=True)
        up_t.start()
        gws = gw.PromptCacheGatewayServer(
            f"http://127.0.0.1:{up.server_port}",
            host="127.0.0.1",
            port=0,
            db_path=self.root / "surr.db",
            request_timeout=0.35,
        )
        gw_t = threading.Thread(target=gws.serve_forever, daemon=True)
        gw_t.start()
        try:
            # 1. Lone surrogate \ud800 JSON must not crash or poison _last_req_by_endpoint
            surr_body = b'{"model":"m","temperature":0.0,"messages":[{"role":"user","content":"bad \\ud800 char"}]}'
            r_surr = self._raw_http(
                gws.server_port,
                f"POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1:{gws.server_port}\r\nContent-Type: application/json\r\nContent-Length: {len(surr_body)}\r\nConnection: close\r\n\r\n".encode("ascii")
                + surr_body,
            )
            self.assertIn(b" 200 ", r_surr[:24], r_surr)

            # Next normal request must also succeed cleanly (prefix-break comparison safe)
            c_next, _, _ = self._http(
                gws.server_port,
                "POST",
                "/v1/chat/completions",
                {"model": "m", "temperature": 0.0, "messages": [{"role": "user", "content": "clean follow-up"}]},
            )
            self.assertEqual(c_next, 200)

            # 2. Duplicate Content-Length, Transfer-Encoding, and truncated body must return 400
            for bad_req in (
                f"POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1:{gws.server_port}\r\nContent-Length: 2\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}".encode("ascii"),
                f"POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1:{gws.server_port}\r\nTransfer-Encoding: chunked\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}".encode("ascii"),
                f"POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1:{gws.server_port}\r\nContent-Length: 50\r\nConnection: close\r\n\r\n{{\"a\":1}}".encode("ascii"),
            ):
                r_bad = self._raw_http(gws.server_port, bad_req, shutdown_write=True)
                self.assertIn(b" 400 ", r_bad[:24], r_bad)

            # 3. Stalled body triggers socket timeout (408) instead of hanging worker thread forever
            with socket.create_connection(("127.0.0.1", gws.server_port), timeout=2.0) as stall_sock:
                stall_sock.settimeout(2.0)
                stall_sock.sendall(
                    f"POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1:{gws.server_port}\r\nContent-Length: 64\r\nConnection: close\r\n\r\n{{\"x\":".encode("ascii")
                )
                r_stall = stall_sock.recv(1024)
            self.assertIn(b" 408 ", r_stall[:24], r_stall)

            # 4. Safe file writer blocks protected extensions & NTFS junctions
            with self.assertRaises(ValueError):
                gw._atomic_write_text(self.root / "bad.py", "x")
            if os.name == "nt":
                real_dir = self.root / "real_target"
                real_dir.mkdir()
                junc_dir = self.root / "junc_link"
                subprocess.run(["cmd", "/c", "mklink", "/J", str(junc_dir), str(real_dir)], check=True, capture_output=True)
                try:
                    with self.assertRaises(ValueError):
                        gw._atomic_write_text(junc_dir / "report.html", "hi")
                finally:
                    os.rmdir(junc_dir)
        finally:
            self._stop_servers(up, up_t, gws, gw_t)


if __name__ == "__main__":
    unittest.main()
