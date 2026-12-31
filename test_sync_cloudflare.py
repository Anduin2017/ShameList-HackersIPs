#!/usr/bin/env python3
"""Unit and mock-API integration tests for sync_cloudflare.py."""

from __future__ import annotations

import json
import tempfile
import threading
import unittest
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

import sync_cloudflare as sc


class MockCloudflareState:
    def __init__(self, initial_ips: list[str], *, kind: str = "ip", max_items: int = 10_000):
        self.account_id = "a" * 32
        self.list_id = "b" * 32
        self.list_name = "hackers"
        self.kind = kind
        self.max_items = max_items
        self.items: dict[str, dict[str, Any]] = {}
        for ip in initial_ips:
            item_id = uuid.uuid4().hex
            self.items[item_id] = {"id": item_id, "ip": ip, "comment": "existing"}
        self.ops: dict[str, dict[str, Any]] = {}
        self.post_calls: list[list[dict[str, Any]]] = []
        self.delete_calls: list[list[dict[str, Any]]] = []
        self.fail_next_op = False
        self.rate_limit_once = False
        self.op_sequence: list[str] = []


def start_mock_server(state: MockCloudflareState) -> tuple[ThreadingHTTPServer, str]:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def _send(self, code: int, body: dict[str, Any], headers: dict[str, str] | None = None) -> None:
            raw = json.dumps(body).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(raw)

        def _read_json(self) -> Any:
            length = int(self.headers.get("Content-Length", "0"))
            if not length:
                return None
            return json.loads(self.rfile.read(length).decode("utf-8"))

        def do_GET(self) -> None:
            if self.headers.get("Authorization") != "Bearer test-token":
                self._send(401, {"success": False, "errors": [{"message": "Unauthorized"}]})
                return

            parsed = urlparse(self.path)
            base = f"/client/v4/accounts/{state.account_id}/rules/lists"

            if parsed.path == f"{base}/{state.list_id}":
                self._send(
                    200,
                    {
                        "success": True,
                        "result": {
                            "id": state.list_id,
                            "name": state.list_name,
                            "kind": state.kind,
                            "num_items": len(state.items),
                        },
                    },
                )
                return

            if parsed.path == f"{base}/{state.list_id}/items":
                qs = parse_qs(parsed.query)
                per_page = int(qs.get("per_page", ["500"])[0])
                cursor = int(qs.get("cursor", ["0"])[0])
                ordered = list(state.items.values())
                page = ordered[cursor : cursor + per_page]
                next_cursor = str(cursor + per_page) if (cursor + per_page) < len(ordered) else None
                result_info: dict[str, Any] = {}
                if next_cursor:
                    result_info["cursors"] = {"after": next_cursor}
                self._send(200, {"success": True, "result": page, "result_info": result_info})
                return

            if parsed.path.startswith(f"{base}/bulk_operations/"):
                op_id = parsed.path.rsplit("/", 1)[-1]
                op = state.ops.get(op_id)
                if not op:
                    self._send(404, {"success": False, "errors": [{"message": "not found"}]})
                    return
                op["polls"] += 1
                if op["polls"] == 1:
                    status = "running"
                elif op["fail"]:
                    status = "failed"
                else:
                    status = "completed"
                self._send(
                    200,
                    {
                        "success": True,
                        "result": {
                            "id": op_id,
                            "status": status,
                            "error": "simulated failure" if status == "failed" else None,
                        },
                    },
                )
                return

            self._send(404, {"success": False, "errors": [{"message": f"unknown path {parsed.path}"}]})

        def do_POST(self) -> None:
            if state.rate_limit_once:
                state.rate_limit_once = False
                self._send(429, {"success": False, "errors": [{"message": "rate limited"}]}, {"Retry-After": "0"})
                return

            payload = self._read_json()
            state.post_calls.append(payload)
            state.op_sequence.append("add")

            if len(state.items) + len(payload) > state.max_items:
                self._send(400, {"success": False, "errors": [{"message": "exceeds account quota"}]})
                return

            op_id = uuid.uuid4().hex
            fail = state.fail_next_op
            state.fail_next_op = False
            if not fail:
                for entry in payload:
                    item_id = uuid.uuid4().hex
                    state.items[item_id] = {
                        "id": item_id,
                        "ip": entry["ip"],
                        "comment": entry.get("comment"),
                    }
            state.ops[op_id] = {"polls": 0, "fail": fail}
            self._send(201, {"success": True, "result": {"operation_id": op_id}})

        def do_DELETE(self) -> None:
            payload = self._read_json()
            del_items = payload.get("items", [])
            state.delete_calls.append(del_items)
            state.op_sequence.append("delete")

            op_id = uuid.uuid4().hex
            fail = state.fail_next_op
            state.fail_next_op = False
            if not fail:
                for entry in del_items:
                    state.items.pop(entry["id"], None)
            state.ops[op_id] = {"polls": 0, "fail": fail}
            self._send(201, {"success": True, "result": {"operation_id": op_id}})

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address
    return server, f"http://{host}:{port}/client/v4"


class ValidationTests(unittest.TestCase):
    def _write_list(self, content: bytes) -> Path:
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        p = Path(td.name) / "list"
        p.write_bytes(content)
        return p

    def test_valid_mixed_ipv4_ipv6(self) -> None:
        p = self._write_list(b"2a09:bac2:2aef:2a0::/64\n2a09:bac3:2aeb:2a0::43:b3\n1.2.3.4\n185.177.72.0/24\n")
        res = sc.validate_list_file(p)
        self.assertEqual(len(res.entries), 4)
        self.assertEqual(res.ipv4_count, 2)
        self.assertEqual(res.ipv6_count, 2)
        self.assertEqual(res.overlap_warnings, [])

    def test_rejects_host_bits(self) -> None:
        p = self._write_list(b"66.249.66.0/22\n")
        with self.assertRaises(sc.ValidationError) as ctx:
            sc.validate_list_file(p)
        self.assertIn("host bits", ctx.exception.errors[0])

    def test_rejects_duplicates(self) -> None:
        p = self._write_list(b"110.249.201.0/24\n110.249.201.0/24\n")
        with self.assertRaises(sc.ValidationError) as ctx:
            sc.validate_list_file(p)
        self.assertIn("duplicate", ctx.exception.errors[0])

    def test_rejects_crlf_and_blank_lines(self) -> None:
        p = self._write_list(b"1.2.3.4\r\n\r\n5.6.7.8\r\n")
        with self.assertRaises(sc.ValidationError) as ctx:
            sc.validate_list_file(p)
        joined = "\n".join(ctx.exception.errors)
        self.assertIn("CR", joined)
        self.assertIn("empty", joined)

    def test_rejects_invalid_cloudflare_prefixes(self) -> None:
        p = self._write_list(b"10.0.0.0/7\n2000::/11\n1.2.3.4/32\n2001:db8::1/128\n")
        with self.assertRaises(sc.ValidationError) as ctx:
            sc.validate_list_file(p)
        self.assertEqual(len(ctx.exception.errors), 4)

    def test_rejects_empty_and_over_quota(self) -> None:
        p_empty = self._write_list(b"")
        with self.assertRaises(sc.ValidationError):
            sc.validate_list_file(p_empty)

        p_over = self._write_list(b"1.1.1.1\n1.1.1.2\n1.1.1.3\n")
        with self.assertRaises(sc.ValidationError):
            sc.validate_list_file(p_over, max_items=2)

    def test_warns_nonfatally_on_overlapping_cidrs(self) -> None:
        p = self._write_list(b"57.141.0.0/16\n57.141.2.0/24\n")
        res = sc.validate_list_file(p)
        self.assertEqual(len(res.entries), 2)
        self.assertEqual(res.overlap_warnings, [("57.141.0.0/16", "57.141.2.0/24")])


class SyncTests(unittest.TestCase):
    def _write_list(self, entries: list[str]) -> Path:
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        p = Path(td.name) / "list"
        p.write_bytes(("\n".join(entries) + "\n").encode("utf-8"))
        return p

    def _make_client(self, state: MockCloudflareState) -> sc.CloudflareClient:
        server, base = start_mock_server(state)
        self.addCleanup(server.shutdown)
        self.addCleanup(server.server_close)
        return sc.CloudflareClient(
            api_token="test-token",
            account_id=state.account_id,
            api_base=base,
            sleep_fn=lambda _: None,
        )

    def test_noop_when_already_in_sync(self) -> None:
        ips = ["1.2.3.4", "185.177.72.0/24", "2a09:bac2:2aef:2a0::/64"]
        state = MockCloudflareState(ips)
        client = self._make_client(state)
        res = sc.sync_list(client=client, list_id=state.list_id, list_path=self._write_list(ips))
        self.assertTrue(res["verified"])
        self.assertEqual(state.post_calls, [])
        self.assertEqual(state.delete_calls, [])

    def test_incremental_add_delete_with_pagination_and_429_retry(self) -> None:
        initial = [f"10.{i // 256}.{i % 256}.1" for i in range(520)] + ["9.9.9.9"]
        desired = initial[:-1] + ["185.177.72.0/24", "2a09:bac3:2aeb:2a0::43:b3"]
        state = MockCloudflareState(initial)
        state.rate_limit_once = True
        client = self._make_client(state)

        res = sc.sync_list(client=client, list_id=state.list_id, list_path=self._write_list(desired))
        self.assertTrue(res["verified"])
        self.assertEqual(res["to_add_count"], 2)
        self.assertEqual(res["to_delete_count"], 1)
        self.assertEqual(res["remote_after_count"], len(desired))
        self.assertEqual(state.op_sequence, ["add", "delete"])

    def test_dry_run_makes_zero_writes(self) -> None:
        state = MockCloudflareState(["1.2.3.4"])
        client = self._make_client(state)
        res = sc.sync_list(
            client=client,
            list_id=state.list_id,
            list_path=self._write_list(["1.2.3.4", "185.177.72.0/24"]),
            dry_run=True,
        )
        self.assertFalse(res["verified"])
        self.assertEqual(res["to_add_count"], 1)
        self.assertEqual(state.post_calls, [])
        self.assertEqual(state.delete_calls, [])

    def test_large_delete_guardrail(self) -> None:
        initial = [f"198.51.100.{i}" for i in range(1, 101)]
        desired = initial[:70]  # 30 deletions = 30% > 10% and > 20 items
        state = MockCloudflareState(initial)
        client = self._make_client(state)

        with self.assertRaises(RuntimeError) as ctx:
            sc.sync_list(client=client, list_id=state.list_id, list_path=self._write_list(desired))
        self.assertIn("Safety guardrail", str(ctx.exception))
        self.assertEqual(state.delete_calls, [])

        # Override allows intentional bulk pruning
        res = sc.sync_list(
            client=client,
            list_id=state.list_id,
            list_path=self._write_list(desired),
            allow_large_delete=True,
        )
        self.assertTrue(res["verified"])
        self.assertEqual(res["remote_after_count"], 70)

    def test_rejects_non_ip_list_kind(self) -> None:
        state = MockCloudflareState(["1.2.3.4"], kind="hostname")
        client = self._make_client(state)
        with self.assertRaises(sc.CloudflareApiError) as ctx:
            sc.sync_list(client=client, list_id=state.list_id, list_path=self._write_list(["1.2.3.4"]))
        self.assertIn("expected kind='ip'", str(ctx.exception))

    def test_failed_bulk_operation_raises(self) -> None:
        state = MockCloudflareState(["1.2.3.4"])
        state.fail_next_op = True
        client = self._make_client(state)
        with self.assertRaises(sc.CloudflareApiError) as ctx:
            sc.sync_list(
                client=client,
                list_id=state.list_id,
                list_path=self._write_list(["1.2.3.4", "5.6.7.8"]),
            )
        self.assertIn("failed", str(ctx.exception))

    def test_quota_aware_delete_first_order(self) -> None:
        initial = ["1.1.1.1", "1.1.1.2", "1.1.1.3"]
        desired = ["1.1.1.1", "1.1.1.2", "2.2.2.2"]
        state = MockCloudflareState(initial, max_items=3)
        client = self._make_client(state)
        res = sc.sync_list(
            client=client,
            list_id=state.list_id,
            list_path=self._write_list(desired),
            max_items=3,
        )
        self.assertTrue(res["verified"])
        self.assertEqual(state.op_sequence, ["delete", "add"])


if __name__ == "__main__":
    unittest.main()
