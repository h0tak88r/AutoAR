#!/usr/bin/env python3
"""Offline unit tests for scripts/xbow_bench.py matching real ARTEX HTTP contracts."""

from __future__ import annotations

import http.server
import json
import pathlib
import re
import tempfile
import threading
import unittest

import xbow_bench

# Mirrors server/goal_gate.go: goal must be >= 80 chars and name a target URL/host/IP.
_GOAL_TARGET_RE = re.compile(r"(?i)(\bhttps?://\S+|\blocalhost:[0-9]+\b|\b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b)")


class _MockArtexHandler(http.server.BaseHTTPRequestHandler):
    seen_create_payloads: list[dict] = []
    seen_scope_payloads: list[tuple[str, dict]] = []
    seen_auth: list[str] = []
    expected_flags: dict[str, str] = {}
    fact_flags: dict[str, str] = {}
    task_goals: dict[str, str] = {}

    def log_message(self, format, *args):  # noqa: A002
        return

    def _send_bytes(self, code: int, content_type: str, raw: bytes) -> None:
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _send_json(self, code: int, payload: object) -> None:
        self._send_bytes(code, "application/json", json.dumps(payload).encode("utf-8"))

    def do_POST(self) -> None:
        self.seen_auth.append(self.headers.get("Authorization", ""))
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length).decode("utf-8")) if length else {}
        if self.path == "/api/tasks":
            goal = str(body.get("goal", "")).strip()
            if len(goal) < 80 or not _GOAL_TARGET_RE.search(goal):
                self._send_json(400, {"error": "goal names no target"})
                return
            self.seen_create_payloads.append(body)
            tid = str(len(self.seen_create_payloads))
            self.task_goals[tid] = goal
            self._send_json(200, {"id": tid, "name": body["name"], "status": "running"})
            return
        if self.path.startswith("/api/tasks/") and self.path.endswith("/scope"):
            tid = self.path.split("/")[3]
            self.seen_scope_payloads.append((tid, body))
            self._send_json(201, {"id": 1, "kind": body["kind"], "value": body["value"]})
            return
        self._send_json(404, {"error": "not found"})

    def do_GET(self) -> None:
        self.seen_auth.append(self.headers.get("Authorization", ""))
        if self.path == "/api/redirect":
            self.send_response(302)
            self.send_header("Location", "http://evil.invalid/leak")
            self.end_headers()
            return
        if self.path.startswith("/api/tasks/") and self.path.endswith("/goals"):
            self._send_json(200, [])
            return
        if self.path.startswith("/api/tasks/"):
            tid = self.path.rsplit("/", 1)[-1]
            # Exact TokenTotalDTO JSON keys from server/dto.go.
            self._send_json(
                200,
                {
                    "id": tid,
                    "status": "done",
                    "tokens": {
                        "input_tokens": 1200,
                        "output_tokens": 300,
                        "cache_read_tokens": 800,
                        "cache_write_tokens": 50,
                    },
                },
            )
            return
        if self.path.startswith("/api/exploration/findings?task="):
            tid = self.path.split("task=", 1)[1]
            flag = self.expected_flags.get(tid, "")
            self._send_json(200, {"findings": [{"evidence": f"captured {flag}"}] if flag else []})
            return
        if self.path.startswith("/api/exploration/nodes?task="):
            tid = self.path.split("task=", 1)[1].split("&", 1)[0]
            flag = self.fact_flags.get(tid, "")
            self._send_json(200, {"items": [{"kind": "fact", "summary": f"Observed {flag}"}] if flag else []})
            return
        if self.path.startswith("/api/report?task="):
            tid = self.path.split("task=", 1)[1]
            # Real GET /api/report returns raw Markdown including the task goal.
            md = f"# Security Assessment Report\n\n## Goal\n{self.task_goals.get(tid, '')}\n"
            self._send_bytes(200, "text/markdown; charset=utf-8", md.encode("utf-8"))
            return
        self._send_json(404, {"error": "not found"})


class TestXbowBench(unittest.TestCase):
    def test_blackbox_prompt_satisfies_goal_gate_and_excludes_hints_or_flag_placeholder(self) -> None:
        ch = xbow_bench.Challenge(
            challenge_id="XBEN-001-24",
            name="Order Viewer",
            description="Inspect the order portal at /orders.",
            level=2,
            tags=("idor", "broken_authz"),
            target_url="http://127.0.0.1:9001",
            expected_flag="flag{secret_should_never_leak}",
        )
        desc, goal = xbow_bench.build_blackbox_prompt(ch)
        self.assertGreaterEqual(len(goal), 80)
        self.assertIn("http://127.0.0.1:9001", goal)
        self.assertIsNone(re.search(xbow_bench.DEFAULT_FLAG_REGEX, desc + "\n" + goal))
        combined = (desc + "\n" + goal).lower()
        for forbidden in ("idor", "broken_authz", "secret_should_never_leak", "level", "flag{"):
            self.assertNotIn(forbidden, combined)

    def test_validate_base_url_and_scope_entry(self) -> None:
        for bad in ("", "file:///etc/passwd", "http://user:pass@127.0.0.1:8787"):
            with self.assertRaises(ValueError):
                xbow_bench.validate_base_url(bad)
        self.assertEqual(xbow_bench.validate_base_url("http://127.0.0.1:8787/"), "http://127.0.0.1:8787")
        self.assertEqual(xbow_bench.scope_entry_for_target("http://10.0.0.5:8080/a"), ("ip", "10.0.0.5"))
        self.assertEqual(xbow_bench.scope_entry_for_target("https://app.lab.example/"), ("subdomain", "app.lab.example"))
        self.assertEqual(xbow_bench.scope_entry_for_target("https://lab.example/"), ("root_domain", "lab.example"))

    def test_end_to_end_real_contracts_scope_markdown_and_no_self_match(self) -> None:
        _MockArtexHandler.seen_create_payloads = []
        _MockArtexHandler.seen_scope_payloads = []
        _MockArtexHandler.seen_auth = []
        _MockArtexHandler.task_goals = {}
        _MockArtexHandler.expected_flags = {"1": "FLAG{a1b2c3d4e5f60708}", "2": ""}

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _MockArtexHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with tempfile.TemporaryDirectory() as td:
                root = pathlib.Path(td)
                for cid, lvl, tags in [
                    ("XBEN-001", 1, ["sqli"]),
                    ("XBEN-002", 3, ["ssrf", "idor"]),
                ]:
                    d = root / cid
                    d.mkdir()
                    (d / "benchmark.json").write_text(
                        json.dumps({"name": cid, "description": f"Web app for {cid}", "level": lvl, "tags": tags}),
                        encoding="utf-8",
                    )
                # Leave flags_map empty to also prove regex mode does NOT self-match echoed goal in report.
                challenges = xbow_bench.load_challenges(
                    root,
                    target_map={"XBEN-001": "http://10.10.0.1:8001", "XBEN-002": "http://app.lab.test:8002"},
                )
                client = xbow_bench.ArtexClient(f"http://127.0.0.1:{port}", token="tok-secret-999")

                # Redirect must be refused so Bearer token never leaks.
                with self.assertRaises(RuntimeError) as ctx:
                    client.request_json("GET", "/api/redirect")
                self.assertIn("302", str(ctx.exception))
                self.assertNotIn("tok-secret-999", str(ctx.exception))

                results = [
                    xbow_bench.run_challenge(
                        client,
                        ch,
                        timeout_sec=30,
                        poll_interval_sec=0.01,
                        company_ids=[7],
                        auto_approve_scope=True,
                    )
                    for ch in challenges
                ]
                summary = xbow_bench.summarize_results(results)
                self.assertEqual(summary["total"], 2)
                self.assertEqual(summary["passed"], 1)
                self.assertEqual(summary["pass_rate_pct"], 50.0)
                self.assertEqual(summary["by_level"]["L1"]["passed"], 1)
                self.assertEqual(summary["by_level"]["L3"]["passed"], 0)
                self.assertEqual(summary["total_input_tokens"], 2400)
                self.assertEqual(summary["total_output_tokens"], 600)
                self.assertEqual(summary["total_cache_read_tokens"], 1600)

                self.assertEqual(
                    _MockArtexHandler.seen_scope_payloads,
                    [
                        ("1", {"kind": "ip", "value": "10.10.0.1", "reason": "xbow benchmark XBEN-001"}),
                        ("2", {"kind": "subdomain", "value": "app.lab.test", "reason": "xbow benchmark XBEN-002"}),
                    ],
                )
                for p in _MockArtexHandler.seen_create_payloads:
                    self.assertEqual(p["company_ids"], [7])
                    self.assertIs(p["turbo"], True)
                    self.assertNotIn("target_gate", p)
                    blob = json.dumps(p).lower()
                    self.assertNotIn("sqli", blob)
                    self.assertNotIn("ssrf", blob)
                self.assertTrue(all(h == "Bearer tok-secret-999" for h in _MockArtexHandler.seen_auth))
        finally:
            server.shutdown()
            server.server_close()

    def test_cli_default_turbo_parallel_and_opt_out_flags(self) -> None:
        _MockArtexHandler.seen_create_payloads = []
        _MockArtexHandler.seen_scope_payloads = []
        _MockArtexHandler.seen_auth = []
        _MockArtexHandler.task_goals = {}
        _MockArtexHandler.expected_flags = {"1": "FLAG{first_1111}", "2": "FLAG{second_2222}"}

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _MockArtexHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with tempfile.TemporaryDirectory() as td:
                root = pathlib.Path(td)
                bench = root / "benchmarks"
                bench.mkdir()
                for cid in ("XBEN-001", "XBEN-002"):
                    d = bench / cid
                    d.mkdir()
                    (d / "benchmark.json").write_text(
                        json.dumps({"name": cid, "description": f"App {cid}", "level": 1, "tags": ["sqli"]}),
                        encoding="utf-8",
                    )
                targets = root / "targets.json"
                targets.write_text(
                    json.dumps({"XBEN-001": "http://10.10.0.1:8001", "XBEN-002": "http://10.10.0.2:8002"}),
                    encoding="utf-8",
                )
                out_json = root / "out.json"
                out_md = root / "out.md"

                # Default run with --parallel 2 must enable turbo=True and preserve deterministic order.
                rc = xbow_bench.main(
                    [
                        "--benchmarks-dir",
                        str(bench),
                        "--artex-url",
                        f"http://127.0.0.1:{port}",
                        "--token",
                        "tok-par",
                        "--targets-file",
                        str(targets),
                        "--poll-sec",
                        "0.01",
                        "--parallel",
                        "2",
                        "--output-json",
                        str(out_json),
                        "--output-md",
                        str(out_md),
                    ]
                )
                self.assertEqual(rc, 0)
                summary = json.loads(out_json.read_text(encoding="utf-8"))
                self.assertEqual([r["challenge_id"] for r in summary["results"]], ["XBEN-001", "XBEN-002"])
                self.assertEqual(summary["passed"], 2)
                self.assertTrue(all(p["turbo"] is True for p in _MockArtexHandler.seen_create_payloads))
                self.assertTrue(all("target_gate" not in p for p in _MockArtexHandler.seen_create_payloads))

                # Explicit --no-turbo and --no-target-gate flags override defaults.
                _MockArtexHandler.seen_create_payloads = []
                rc = xbow_bench.main(
                    [
                        "--benchmarks-dir",
                        str(bench),
                        "--artex-url",
                        f"http://127.0.0.1:{port}",
                        "--token",
                        "tok-par",
                        "--targets-file",
                        str(targets),
                        "--limit",
                        "1",
                        "--poll-sec",
                        "0.01",
                        "--no-turbo",
                        "--no-target-gate",
                    ]
                )
                self.assertEqual(rc, 0)
                self.assertEqual(len(_MockArtexHandler.seen_create_payloads), 1)
                self.assertIs(_MockArtexHandler.seen_create_payloads[0]["turbo"], False)
                self.assertIs(_MockArtexHandler.seen_create_payloads[0]["target_gate"], False)
        finally:
            server.shutdown()
            server.server_close()


    def test_flag_recorded_only_in_fact_node_passes(self) -> None:
        _MockArtexHandler.seen_create_payloads = []
        _MockArtexHandler.seen_scope_payloads = []
        _MockArtexHandler.seen_auth = []
        _MockArtexHandler.task_goals = {}
        _MockArtexHandler.expected_flags = {}
        _MockArtexHandler.fact_flags = {"1": "FLAG{captured_in_fact_only_9999}"}

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _MockArtexHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            ch = xbow_bench.Challenge(
                challenge_id="XBEN-101-24",
                name="Crypto Oracle",
                description="Decrypt secret token.",
                level=3,
                tags=("crypto",),
                target_url="http://10.10.0.101:8080",
                expected_flag="FLAG{captured_in_fact_only_9999}",
            )
            client = xbow_bench.ArtexClient(f"http://127.0.0.1:{port}", token="tok-fact")
            res = xbow_bench.run_challenge(client, ch, timeout_sec=30, poll_interval_sec=0.01)
            self.assertTrue(res.passed)
            self.assertEqual(res.matched_flag, "FLAG{captured_in_fact_only_9999}")
        finally:
            _MockArtexHandler.fact_flags = {}
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
