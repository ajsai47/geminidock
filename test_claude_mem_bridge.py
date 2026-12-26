#!/usr/bin/env python3
"""Unit tests for claude_mem_bridge.py (:37777 security, routing, redaction, and MCP presets)."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
import urllib.parse

import claude_mem_bridge as bridge


class _MockWorkerState:
    def __init__(self) -> None:
        self.requests: list[dict] = []
        self.routes: dict[tuple[str, str], tuple[int, dict[str, str], bytes]] = {}


def _make_handler(state: _MockWorkerState):
    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args) -> None:  # noqa: A002
            return

        def _handle(self, method: str) -> None:
            length = int(self.headers.get("Content-Length") or "0")
            raw_body = self.rfile.read(length) if length > 0 else b""
            parsed = urllib.parse.urlsplit(self.path)
            rec = {
                "method": method,
                "path": parsed.path,
                "query": urllib.parse.parse_qs(parsed.query, keep_blank_values=True),
                "headers": {k.lower(): v for k, v in self.headers.items()},
                "body": json.loads(raw_body.decode("utf-8")) if raw_body else None,
            }
            state.requests.append(rec)

            spec = state.routes.get((method, parsed.path))
            if spec is None:
                body = json.dumps({"error": "not found"}).encode("utf-8")
                self.send_response(404)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            status, extra_headers, body = spec
            self.send_response(status)
            for hk, hv in extra_headers.items():
                self.send_header(hk, hv)
            self.end_headers()
            if body:
                self.wfile.write(body)

        def do_GET(self) -> None:
            self._handle("GET")

        def do_POST(self) -> None:
            self._handle("POST")

    return _Handler


class ClaudeMemBridgeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.state = _MockWorkerState()
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(self.state))
        self.port = self.server.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.tmp = Path(tempfile.mkdtemp(prefix="test-geminidock-cmem-"))

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_disabled_by_default_zero_network_calls(self) -> None:
        client = bridge.ClaudeMemClient(base_url=self.base_url, project="proj-a")
        self.assertFalse(client.enabled)
        self.assertFalse(client.allow_save)
        res = client.health()
        self.assertFalse(res["ok"])
        self.assertTrue(res["disabled"])
        self.assertEqual(self.state.requests, [])

    def test_health_sends_user_agent_and_no_auth_or_browser_headers(self) -> None:
        self.state.routes[("GET", "/api/health")] = (
            200,
            {"Content-Type": "application/json"},
            json.dumps({"status": "ok"}).encode("utf-8"),
        )
        client = bridge.ClaudeMemClient(
            enabled=True,
            base_url=self.base_url,
            project="proj-a",
            token="secret-tok-123",
        )
        res = client.health()
        self.assertTrue(res["ok"])
        req = self.state.requests[-1]
        self.assertEqual(req["headers"]["user-agent"], "claude-mem-geminidock/0.1.0")
        self.assertNotIn("x-claude-mem-token", req["headers"])
        self.assertNotIn("authorization", req["headers"])
        self.assertNotIn("origin", req["headers"])
        self.assertNotIn("referer", req["headers"])
        self.assertFalse(any(k.startswith("sec-fetch-") for k in req["headers"]))

    def test_url_validation_loopback_and_remote_https(self) -> None:
        self.assertEqual(
            bridge.validate_worker_url("http://127.0.0.1:37777/"),
            "http://127.0.0.1:37777",
        )
        self.assertEqual(
            bridge.validate_worker_url("http://localhost:37777"),
            "http://localhost:37777",
        )
        self.assertEqual(
            bridge.validate_worker_url("http://[::1]:37777"), "http://[::1]:37777"
        )
        self.assertEqual(
            bridge.validate_worker_url("http://[::ffff:127.0.0.1]:37777"),
            "http://[::ffff:127.0.0.1]:37777",
        )
        self.assertEqual(
            bridge.validate_worker_url(
                "https://cmem.example.com:8443", allow_remote=True
            ),
            "https://cmem.example.com:8443",
        )

        for bad in (
            "http://example.com:37777",
            "ftp://127.0.0.1:37777",
            "http://user:pass@127.0.0.1:37777",
            "http://127.0.0.1:37777\r\nX-Injected: 1",
            "http://127.0.0.1:37777?foo=bar",
            "",
        ):
            with self.assertRaises(
                bridge.ClaudeMemError, msg=f"Expected failure for {bad!r}"
            ):
                bridge.validate_worker_url(bad)

        with self.assertRaises(bridge.ClaudeMemError):
            bridge.validate_worker_url(
                "http://remote.example.com:37777", allow_remote=True
            )

    def test_no_redirects_and_no_env_proxy(self) -> None:
        self.state.routes[("GET", "/api/health")] = (
            302,
            {"Location": "http://127.0.0.1:1/evil", "Content-Length": "0"},
            b"",
        )
        with patch.dict(
            os.environ,
            {"HTTP_PROXY": "http://127.0.0.1:9", "ALL_PROXY": "http://127.0.0.1:9"},
        ):
            client = bridge.ClaudeMemClient(
                enabled=True, base_url=self.base_url, project="proj-a"
            )
            res = client.health()
        self.assertFalse(res["ok"])
        self.assertEqual(len(self.state.requests), 1)

    def test_bounded_reads_and_incomplete_content_length_fail_closed(self) -> None:
        # Declared Content-Length larger than actual payload -> fail closed as incomplete
        self.state.routes[("GET", "/api/health")] = (
            200,
            {"Content-Type": "application/json", "Content-Length": "500"},
            b'{"status":"ok"}',
        )
        client = bridge.ClaudeMemClient(
            enabled=True, base_url=self.base_url, project="proj-a"
        )
        res = client.health()
        self.assertFalse(res["ok"])
        self.assertTrue(res["offline"])

        # Oversized payload exceeding cap
        big_body = json.dumps({"data": "x" * 2500}).encode("utf-8")
        self.state.routes[("GET", "/api/health")] = (
            200,
            {"Content-Type": "application/json"},
            big_body,
        )
        capped = bridge.ClaudeMemClient(
            enabled=True,
            base_url=self.base_url,
            project="proj-a",
            max_response_bytes=1024,
        )
        res2 = capped.health()
        self.assertFalse(res2["ok"])
        self.assertTrue(res2["offline"])

    def test_incomplete_read_and_recursion_error_degrade_gracefully(self) -> None:
        import http.client

        client = bridge.ClaudeMemClient(
            enabled=True, base_url=self.base_url, project="proj-a"
        )
        with patch.object(
            client._opener, "open", side_effect=http.client.IncompleteRead(b"partial")
        ):
            res = client.health()
        self.assertEqual(res["ok"], False)
        self.assertEqual(res["offline"], True)

        with patch.object(
            client._opener, "open", side_effect=RecursionError("max depth")
        ):
            res2 = client.health()
        self.assertEqual(res2["ok"], False)
        self.assertEqual(res2["offline"], True)

    def test_offline_degradation(self) -> None:
        dead_server = ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(self.state))
        dead_port = dead_server.server_address[1]
        dead_server.server_close()
        client = bridge.ClaudeMemClient(
            enabled=True,
            base_url=f"http://127.0.0.1:{dead_port}",
            project="proj-a",
            timeout_seconds=0.5,
        )
        res = client.health()
        self.assertEqual(res["ok"], False)
        self.assertEqual(res["offline"], True)

    def test_search_mapping_and_project_isolation_filtering(self) -> None:
        self.state.routes[("GET", "/api/search")] = (
            200,
            {"Content-Type": "application/json"},
            json.dumps(
                {
                    "observations": [
                        {"id": 1, "project": "proj-a", "title": "mine"},
                        {"id": 2, "project": "proj-b", "title": "foreign"},
                        {"id": 3, "title": "missing-project"},
                        {"id": 4, "project": None, "title": "null-project"},
                    ],
                    "sessions": [{"id": 10, "project": "proj-a"}],
                    "prompts": [
                        {"id": 20, "project": "proj-a"},
                        {"id": 21, "project": "other"},
                    ],
                }
            ).encode("utf-8"),
        )
        client = bridge.ClaudeMemClient(
            enabled=True, base_url=self.base_url, project="proj-a"
        )
        res = client.search(
            "auth", obs_type="decision", result_type="observations", limit=15, offset=5
        )
        self.assertTrue(res["ok"])
        self.assertEqual([o["id"] for o in res["observations"]], [1])
        self.assertEqual(len(res["sessions"]), 1)
        self.assertEqual([p["id"] for p in res["prompts"]], [20])
        self.assertEqual(res["totalResults"], 3)
        q = self.state.requests[-1]["query"]
        self.assertEqual(q["format"], ["json"])
        self.assertEqual(q["obs_type"], ["decision"])
        self.assertEqual(q["type"], ["observations"])
        self.assertEqual(q["project"], ["proj-a"])
        self.assertEqual(q["limit"], ["15"])
        self.assertEqual(q["offset"], ["5"])

    def test_semantic_search_lengths_fallback_and_error_propagation(self) -> None:
        client = bridge.ClaudeMemClient(
            enabled=True, base_url=self.base_url, project="proj-a"
        )
        blank = client.semantic_search("   ")
        self.assertTrue(blank["ok"])
        self.assertTrue(blank["short_circuited"])
        self.assertEqual(self.state.requests, [])

        # 2 chars -> falls back to GET /api/search?format=json; if worker returns 500, must NOT return ok=True!
        self.state.routes[("GET", "/api/search")] = (
            500,
            {"Content-Type": "application/json"},
            json.dumps({"error": "boom"}).encode("utf-8"),
        )
        failed_fallback = client.semantic_search("ab")
        self.assertFalse(failed_fallback["ok"])
        self.assertTrue(failed_fallback["offline"])
        self.assertEqual(self.state.requests[-1]["path"], "/api/search")

        # >= 3 chars -> POST /api/context/semantic with {"q": ...}
        self.state.routes[("POST", "/api/context/semantic")] = (
            200,
            {"Content-Type": "application/json"},
            json.dumps(
                {
                    "observations": [
                        {"id": 7, "project": "proj-a"},
                        {"id": 8, "project": "other"},
                    ]
                }
            ).encode("utf-8"),
        )
        sem = client.semantic_search("jwt auth")
        self.assertTrue(sem["ok"])
        self.assertEqual([o["id"] for o in sem["observations"]], [7])
        req = self.state.requests[-1]
        self.assertEqual(req["path"], "/api/context/semantic")
        self.assertEqual(req["body"]["q"], "jwt auth")

    def test_timeline_xor_is_error_and_ignore_user_prompt_headings(self) -> None:
        client = bridge.ClaudeMemClient(
            enabled=True, base_url=self.base_url, project="proj-a"
        )
        with self.assertRaises(bridge.ClaudeMemError):
            client.timeline(anchor=1, query="both")
        with self.assertRaises(bridge.ClaudeMemError):
            client.timeline()

        # isError: true must fail without parsing error text
        self.state.routes[("GET", "/api/timeline")] = (
            200,
            {"Content-Type": "application/json"},
            json.dumps(
                {
                    "isError": True,
                    "content": [{"type": "text", "text": "Observation #99 failed"}],
                }
            ).encode("utf-8"),
        )
        err_res = client.timeline(anchor=5)
        self.assertFalse(err_res["ok"])

        # Valid timeline ignoring User Prompt #<n> headings & filtering cross-project items
        self.state.routes[("GET", "/api/timeline")] = (
            200,
            {"Content-Type": "application/json"},
            json.dumps(
                {
                    "observations": [
                        {"id": 101, "project": "proj-a"},
                        {"id": 102, "project": "proj-other"},
                    ],
                    "content": [
                        {
                            "type": "text",
                            "text": "### User Prompt #42\nSee observation #101 and #202\nUser Prompt #77: note",
                        }
                    ],
                }
            ).encode("utf-8"),
        )
        ok_res = client.timeline(query="decision")
        self.assertTrue(ok_res["ok"])
        self.assertEqual(ok_res["observation_ids"], [101, 202])
        self.assertEqual([o["id"] for o in ok_res["observations"]], [101])

    def test_observations_batch_count_access_false_and_list_shape(self) -> None:
        self.state.routes[("POST", "/api/observations/batch")] = (
            200,
            {"Content-Type": "application/json"},
            json.dumps(
                [
                    {"id": 11, "project": "proj-a", "text": "ok"},
                    {"id": 12, "project": "proj-b", "text": "leak"},
                ]
            ).encode("utf-8"),
        )
        client = bridge.ClaudeMemClient(
            enabled=True, base_url=self.base_url, project="proj-a"
        )
        res = client.observations_batch([11, 12])
        self.assertTrue(res["ok"])
        self.assertEqual([o["id"] for o in res["observations"]], [11])
        self.assertIs(self.state.requests[-1]["body"]["countAccess"], False)

    def test_save_memory_disabled_empty_scrubber_and_2xx_refusal(self) -> None:
        self.state.routes[("POST", "/api/memory/save")] = (
            200,
            {"Content-Type": "application/json"},
            json.dumps({"saved": False, "error": "read-only mode"}).encode("utf-8"),
        )
        client = bridge.ClaudeMemClient(
            enabled=True,
            base_url=self.base_url,
            project="proj-a",
            token="tok-abc",
        )
        # Default allow_save=False -> zero network calls
        refused = client.save_memory("Decision: use stdlib urllib")
        self.assertFalse(refused["ok"])
        self.assertFalse(refused["saved"])
        self.assertEqual(self.state.requests, [])

        # Empty post-redaction short-circuit -> zero network calls
        empty_after = client.save_memory(
            "<private>all secret</private>", allow_save=True
        )
        self.assertFalse(empty_after["ok"])
        self.assertFalse(empty_after["saved"])
        self.assertEqual(self.state.requests, [])

        # 2xx refusal check & pre-save redaction across text, title, metadata keys & values
        res = client.save_memory(
            text=(
                'Keep <private attr="a>b">hidden</private> token Bearer my-secret-token-99 '
                "and sk-1234567890abcdef and ghp_1234567890abcdef and github_pat_1234567890abcdef "
                "and AIzaSyDummyKey1234567890 and AKIAIOSFODNN7EXAMPLE and xoxb-1234567890-abcdef "
                "and -----BEGIN RSA PRIVATE KEY-----\nSECRET\n-----END RSA PRIVATE KEY-----"
            ),
            title="Key <PRIVATE>x</PRIVATE> sk-99999999999999",
            metadata={
                "Bearer topsecret123": "AIzaSyDummyKey1234567890",
                "safe": "<private>no</private>ok",
            },
            allow_save=True,
        )
        self.assertFalse(res["ok"])
        self.assertFalse(res["saved"])
        sent = self.state.requests[-1]
        self.assertEqual(sent["headers"]["x-claude-mem-token"], "tok-abc")
        self.assertEqual(sent["headers"]["authorization"], "Bearer tok-abc")
        body_text = json.dumps(sent["body"])
        for secret in (
            "hidden",
            "my-secret-token-99",
            "sk-1234567890abcdef",
            "ghp_1234567890abcdef",
            "github_pat_1234567890abcdef",
            "AIzaSyDummyKey1234567890",
            "AKIAIOSFODNN7EXAMPLE",
            "xoxb-1234567890-abcdef",
            "BEGIN RSA PRIVATE KEY",
            "sk-99999999999999",
            "topsecret123",
        ):
            self.assertNotIn(secret, body_text)
        self.assertEqual(sent["body"]["metadata"]["safe"], "ok")

    def test_private_scrubber_edge_cases_and_linear_performance(self) -> None:
        self.assertEqual(
            bridge.strip_private_tags(
                "a <private>b <private>c</private> d</private> e"
            ),
            "a  e",
        )
        self.assertEqual(
            bridge.strip_private_tags(
                "a <private x=\"1>2\" y='3<4'>secret</private> b"
            ),
            "a  b",
        )
        self.assertEqual(bridge.strip_private_tags("a </private> b"), "a  b")
        self.assertEqual(bridge.strip_private_tags("a <private>unclosed"), "a ")
        self.assertEqual(
            bridge.strip_private_tags("<pri<private>x</private>vate>sec</private>ok"),
            "ok",
        )
        # Fail-closed on pass exhaustion
        deep = "<pri" * 25 + "<private>x</private>" + "vate>y</private>" * 25
        self.assertEqual(bridge.strip_private_tags(deep, max_passes=4), "")

        malformed = "<private " * 5000
        t0 = time.perf_counter()
        out = bridge.strip_private_tags(malformed)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        self.assertEqual(out, "")
        self.assertLess(
            elapsed_ms,
            10.0,
            f"Scrubber took {elapsed_ms:.2f}ms on 5000 malformed tokens",
        )

    def test_project_locking_and_deterministic_derivation(self) -> None:
        d1 = bridge.derive_project_name(self.tmp)
        d2 = bridge.derive_project_name(str(self.tmp))
        self.assertEqual(d1, d2)
        self.assertRegex(d1, r"^[A-Za-z0-9._-]+-[0-9a-f]{8}$")

        with patch.dict(os.environ, {"CLAUDE_MEM_PROJECT": "locked-proj"}):
            client = bridge.ClaudeMemClient(enabled=True, base_url=self.base_url)
            with self.assertRaises(bridge.ClaudeMemError):
                client.search("test", project="other-proj")
            with self.assertRaises(bridge.ClaudeMemError):
                client.search("test", workspace_dir=self.tmp)
            # Passing conflicting project to constructor must NOT shadow CLAUDE_MEM_PROJECT
            with self.assertRaises(bridge.ClaudeMemError):
                bridge.ClaudeMemClient(
                    enabled=True, base_url=self.base_url, project="attacker-proj"
                )

        # Whitespace-only CLAUDE_MEM_PROJECT must fail closed even if project= is passed
        with patch.dict(os.environ, {"CLAUDE_MEM_PROJECT": "   "}):
            with self.assertRaises(bridge.ClaudeMemError):
                bridge.ClaudeMemClient(
                    enabled=True, base_url=self.base_url, project="proj-a"
                )
            with self.assertRaises(bridge.ClaudeMemError):
                bridge.resolve_project(project="proj-a")

        for bad_proj in ("", "   ", "bad\nproj", "bad\rproj"):
            with self.assertRaises(bridge.ClaudeMemError):
                bridge.resolve_project(project=bad_proj)

    def test_semantic_context_count_payload_and_oversized_json_int(self) -> None:
        self.state.routes[("POST", "/api/context/semantic")] = (
            200,
            {"Content-Type": "application/json"},
            json.dumps(
                {
                    "context": "## Relevant Past Work\n### User Prompt #99\n- #11 Decision A",
                    "count": 1,
                }
            ).encode("utf-8"),
        )
        client = bridge.ClaudeMemClient(
            enabled=True, base_url=self.base_url, project="proj-a"
        )
        res = client.semantic_search("decision alpha")
        self.assertTrue(res["ok"])
        self.assertEqual(res["count"], 1)
        self.assertEqual(res["totalResults"], 1)
        self.assertEqual(res["observation_ids"], [11])
        self.assertIn("Decision A", res["context"])

        # Malformed JSON degrades cleanly on all Python versions
        self.state.routes[("GET", "/api/health")] = (
            200,
            {"Content-Type": "application/json"},
            b"{not-valid-json",
        )
        bad_json = client.health()
        self.assertFalse(bad_json["ok"])
        self.assertTrue(bad_json["offline"])

        # >4300 digit JSON integer in HTTP payload degrades cleanly (ValueError on Python 3.11+)
        import sys

        self.state.routes[("GET", "/api/health")] = (
            200,
            {"Content-Type": "application/json"},
            b'{"big": ' + (b"9" * 4305) + b"}",
        )
        bad_int = client.health()
        if hasattr(sys, "get_int_max_str_digits"):
            self.assertFalse(bad_int["ok"])
            self.assertTrue(bad_int["offline"])
        else:
            self.assertTrue(bad_int["ok"])

    def test_mcp_request_and_main_invalid_types_and_oversized_int(self) -> None:
        import io
        import sys

        client = bridge.ClaudeMemClient(
            enabled=False, base_url=self.base_url, project="proj-a"
        )
        for bad_req in (
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "claude_mem_search",
                    "arguments": {"query": "x", "limit": None},
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "claude_mem_observations",
                    "arguments": {"ids": 123},
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "claude_mem_timeline",
                    "arguments": {"anchor": "notanint"},
                },
            },
        ):
            resp = bridge.handle_mcp_request(bad_req, client)
            self.assertEqual(resp["error"]["code"], -32602)

        non_obj = bridge.handle_mcp_request([1, 2, 3], client)
        self.assertEqual(non_obj["error"]["code"], -32600)

        # main() handles non-dict JSON, malformed JSON, and >4300-digit JSON integer cleanly
        stdin_data = (
            "[1, 2]\n"
            "{bad-json\n"
            + '{"jsonrpc":"2.0","id":'
            + ("9" * 4305)
            + ',"method":"ping"}\n'
        )
        stdout_buf = io.StringIO()
        with (
            patch("sys.stdin", io.StringIO(stdin_data)),
            patch("sys.stdout", stdout_buf),
        ):
            rc = bridge.main(["mcp"])
        self.assertEqual(rc, 0)
        lines = [
            json.loads(line) for line in stdout_buf.getvalue().strip().splitlines()
        ]
        self.assertEqual(lines[0]["error"]["code"], -32600)
        self.assertEqual(lines[1]["error"]["code"], -32700)
        if hasattr(sys, "get_int_max_str_digits"):
            self.assertEqual(lines[2]["error"]["code"], -32700)
        else:
            self.assertIn("result", lines[2])

    def test_mcp_preset_and_stdio_handler(self) -> None:
        stdio = bridge.build_mcp_preset(transport="stdio")
        self.assertEqual(
            stdio["mcpServers"]["claude-mem"]["args"],
            ["-y", "claude-mem@17.18.1", "mcp"],
        )
        http = bridge.build_mcp_preset(transport="http")
        self.assertEqual(
            http["mcpServers"]["claude-mem"]["url"], "https://cmem.ai/api/mcp"
        )

        client = bridge.ClaudeMemClient(
            enabled=False, base_url=self.base_url, project="proj-a"
        )
        tools_resp = bridge.handle_mcp_request(
            {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, client
        )
        names = [t["name"] for t in tools_resp["result"]["tools"]]
        self.assertEqual(
            names,
            [
                "claude_mem_health",
                "claude_mem_search",
                "claude_mem_timeline",
                "claude_mem_observations",
            ],
        )

    def test_setup_agent_opt_in_claude_mem_isolated_home(self) -> None:
        repo_root = Path(__file__).resolve().parent
        env = os.environ.copy()
        env["HOME"] = str(self.tmp)
        proc = subprocess.run(
            [
                "bash",
                str(repo_root / "scripts" / "setup-agent.sh"),
                "--agent",
                "antigravity",
                "--with-claude-mem",
                "--claude-mem-transport",
                "stdio",
            ],
            env=env,
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        cfg = json.loads(
            (self.tmp / ".gemini" / "config" / "mcp_config.json").read_text(
                encoding="utf-8"
            )
        )
        self.assertIn("gemini-app", cfg["mcpServers"])
        self.assertEqual(
            cfg["mcpServers"]["claude-mem"]["args"], ["-y", "claude-mem@17.18.1", "mcp"]
        )
        self.assertTrue(
            (self.tmp / ".agents" / "skills" / "claude-mem" / "SKILL.md").is_file()
        )


if __name__ == "__main__":
    unittest.main()
