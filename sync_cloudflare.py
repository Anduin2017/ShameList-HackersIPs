#!/usr/bin/env python3
"""Validate ShameList IP/CIDR entries and incrementally sync them to a Cloudflare IP List.

Zero third-party dependencies (Python 3.10+ standard library only).

Subcommands:
    validate  Validate list syntax, canonical form, uniqueness, and Cloudflare constraints.
    sync      Validate list and incrementally sync additions/deletions to a Cloudflare IP List.

Environment variables for `sync`:
    CLOUDFLARE_API_TOKEN     Cloudflare API token with Account Filter Lists: Edit (or Read for --dry-run).
    CLOUDFLARE_ACCOUNT_ID    32-char Cloudflare account ID.
    CLOUDFLARE_LIST_ID       32-char Cloudflare Custom IP List ID.
    CLOUDFLARE_ITEM_COMMENT  Optional comment for newly added entries (default: "ShameList-HackersIPs").
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any

DEFAULT_API_BASE = "https://api.cloudflare.com/client/v4"
DEFAULT_MAX_ITEMS = 10_000
DEFAULT_WARN_THRESHOLD = 9_000
DEFAULT_BATCH_SIZE = 500
DEFAULT_MAX_DELETE_RATIO = 0.10
DEFAULT_MAX_DELETE_COUNT = 20
DEFAULT_POLL_TIMEOUT_SECONDS = 300
DEFAULT_REQUEST_TIMEOUT_SECONDS = 30
DEFAULT_MAX_RETRIES = 6


@dataclass(frozen=True)
class ValidationResult:
    entries: list[str]
    ipv4_count: int
    ipv6_count: int
    overlap_warnings: list[tuple[str, str]]
    quota_warning: str | None


class ValidationError(Exception):
    def __init__(self, errors: list[str]):
        self.errors = errors
        super().__init__("\n".join(errors))


class CloudflareApiError(Exception):
    def __init__(self, message: str, status_code: int | None = None):
        self.status_code = status_code
        super().__init__(message)


def normalize_entry(raw: str) -> tuple[str, ipaddress.IPv4Network | ipaddress.IPv6Network]:
    """Parse an IP or CIDR strictly and return its Cloudflare-canonical string and network."""
    if "/" in raw:
        net = ipaddress.ip_network(raw, strict=True)
        if net.version == 4 and net.prefixlen == 32:
            raise ValueError(f"bare IPv4 address should omit /32: {raw}")
        if net.version == 6 and net.prefixlen == 128:
            raise ValueError(f"bare IPv6 address should omit /128: {raw}")
        if net.version == 4 and not (8 <= net.prefixlen <= 32):
            raise ValueError(f"Cloudflare IPv4 CIDR prefix must be /8-/32: {raw}")
        if net.version == 6 and not (12 <= net.prefixlen <= 128):
            raise ValueError(f"Cloudflare IPv6 CIDR prefix must be /12-/128: {raw}")
        canonical = str(net)
    else:
        ip = ipaddress.ip_address(raw)
        net = ipaddress.ip_network(f"{ip}/{ip.max_prefixlen}", strict=True)
        canonical = str(ip)

    if canonical != raw:
        raise ValueError(f"non-canonical representation '{raw}' (expected '{canonical}')")
    return canonical, net


def normalize_remote_ip(raw: str) -> str:
    """Normalize a remote Cloudflare IP list entry to the same canonical representation."""
    text = raw.strip()
    if "/" in text:
        net = ipaddress.ip_network(text, strict=False)
        if (net.version == 4 and net.prefixlen == 32) or (net.version == 6 and net.prefixlen == 128):
            return str(net.network_address)
        return str(net)
    return str(ipaddress.ip_address(text))


def validate_list_file(
    list_path: Path,
    *,
    max_items: int = DEFAULT_MAX_ITEMS,
    warn_threshold: int = DEFAULT_WARN_THRESHOLD,
) -> ValidationResult:
    if not list_path.is_file():
        raise ValidationError([f"List file not found: {list_path}"])

    raw_bytes = list_path.read_bytes()
    errors: list[str] = []
    if b"\r" in raw_bytes:
        errors.append("File contains CR (\\r) characters; LF line endings are required.")

    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValidationError([f"File is not valid UTF-8: {exc}"]) from exc

    lines = text.splitlines()
    entries: list[str] = []
    seen: dict[str, int] = {}
    v4_nets: list[tuple[str, ipaddress.IPv4Network]] = []
    v6_nets: list[tuple[str, ipaddress.IPv6Network]] = []

    for line_no, raw_line in enumerate(lines, 1):
        stripped = raw_line.strip()
        if not stripped:
            errors.append(f"Line {line_no}: empty or whitespace-only line is not allowed.")
            continue
        if stripped != raw_line:
            errors.append(f"Line {line_no}: leading/trailing whitespace around '{stripped}'.")
            continue

        try:
            canonical, net = normalize_entry(stripped)
        except ValueError as exc:
            errors.append(f"Line {line_no}: {exc}")
            continue

        if canonical in seen:
            errors.append(
                f"Line {line_no}: duplicate entry '{canonical}' (first seen on line {seen[canonical]})."
            )
            continue

        seen[canonical] = line_no
        entries.append(canonical)
        if net.version == 4:
            v4_nets.append((canonical, net))
        else:
            v6_nets.append((canonical, net))

    if not entries and not errors:
        errors.append("List file is empty; refusing to accept 0 entries.")

    if len(entries) > max_items:
        errors.append(
            f"List contains {len(entries)} entries, exceeding max allowed quota of {max_items}."
        )

    if errors:
        raise ValidationError(errors)

    overlap_warnings: list[tuple[str, str]] = []
    for group in (v4_nets, v6_nets):
        ordered = sorted(group, key=lambda item: (int(item[1].network_address), item[1].prefixlen))
        # Maintain active covering prefix to detect subsumed/overlapping entries in O(n log n)
        stack: list[tuple[str, Any]] = []
        for entry_str, net in ordered:
            while stack and int(stack[-1][1].broadcast_address) < int(net.network_address):
                stack.pop()
            if stack and stack[-1][1].overlaps(net):
                overlap_warnings.append((stack[-1][0], entry_str))
            stack.append((entry_str, net))

    quota_warning: str | None = None
    if len(entries) >= warn_threshold:
        quota_warning = (
            f"List count ({len(entries)}) is approaching Cloudflare quota ({max_items})."
        )

    return ValidationResult(
        entries=entries,
        ipv4_count=len(v4_nets),
        ipv6_count=len(v6_nets),
        overlap_warnings=overlap_warnings,
        quota_warning=quota_warning,
    )


class CloudflareClient:
    def __init__(
        self,
        *,
        api_token: str,
        account_id: str,
        api_base: str = DEFAULT_API_BASE,
        timeout_seconds: int = DEFAULT_REQUEST_TIMEOUT_SECONDS,
        max_retries: int = DEFAULT_MAX_RETRIES,
        sleep_fn=time.sleep,
    ):
        self._api_token = api_token
        self.account_id = account_id
        self.api_base = api_base.rstrip("/")
        self.timeout_seconds = timeout_seconds
        self.max_retries = max_retries
        self._sleep = sleep_fn

    def request(
        self,
        method: str,
        path: str,
        payload: Any | None = None,
    ) -> dict[str, Any]:
        url = f"{self.api_base}{path}"
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        headers = {
            "Authorization": f"Bearer {self._api_token}",
            "Accept": "application/json",
            "User-Agent": "ShameList-Cloudflare-Sync/1.0",
        }
        if data is not None:
            headers["Content-Type"] = "application/json"

        last_err: Exception | None = None
        for attempt in range(self.max_retries + 1):
            req = urllib.request.Request(url, data=data, headers=headers, method=method)
            try:
                with urllib.request.urlopen(req, timeout=self.timeout_seconds) as resp:
                    raw = resp.read().decode("utf-8")
                    body = json.loads(raw)
                    if not body.get("success", False):
                        raise CloudflareApiError(
                            f"Cloudflare API {method} {path} returned success=false: {body.get('errors')}",
                            status_code=resp.status,
                        )
                    return body
            except urllib.error.HTTPError as exc:
                status = exc.code
                raw_err = exc.read().decode("utf-8", errors="replace")
                exc.close()
                if status in (429, 500, 502, 503, 504) and attempt < self.max_retries:
                    retry_after = exc.headers.get("Retry-After") if exc.headers else None
                    delay = float(retry_after) if (retry_after and retry_after.isdigit()) else min(2.0 ** attempt, 30.0)
                    print(
                        f"[RETRY] {method} {path} returned HTTP {status}; retrying in {delay:.1f}s "
                        f"(attempt {attempt + 1}/{self.max_retries})",
                        file=sys.stderr,
                    )
                    self._sleep(delay)
                    last_err = CloudflareApiError(f"HTTP {status}: {raw_err}", status_code=status)
                    continue
                raise CloudflareApiError(
                    f"Cloudflare API {method} {path} failed with HTTP {status}: {raw_err}",
                    status_code=status,
                ) from exc
            except urllib.error.URLError as exc:
                if attempt < self.max_retries:
                    delay = min(2.0 ** attempt, 30.0)
                    print(
                        f"[RETRY] {method} {path} network error ({exc.reason}); retrying in {delay:.1f}s "
                        f"(attempt {attempt + 1}/{self.max_retries})",
                        file=sys.stderr,
                    )
                    self._sleep(delay)
                    last_err = exc
                    continue
                raise CloudflareApiError(
                    f"Cloudflare API {method} {path} network error: {exc.reason}"
                ) from exc

        raise CloudflareApiError(f"Cloudflare API {method} {path} exhausted retries: {last_err}")

    def get_list_metadata(self, list_id: str) -> dict[str, Any]:
        body = self.request("GET", f"/accounts/{self.account_id}/rules/lists/{list_id}")
        result = body.get("result")
        if not isinstance(result, dict):
            raise CloudflareApiError(f"Unexpected list metadata payload for {list_id}")
        return result

    def get_all_list_items(self, list_id: str, per_page: int = 500) -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = []
        cursor: str | None = None
        seen_cursors: set[str] = set()

        while True:
            query = f"?per_page={per_page}"
            if cursor:
                query += f"&cursor={urllib.parse.quote(cursor, safe='')}"
            body = self.request("GET", f"/accounts/{self.account_id}/rules/lists/{list_id}/items{query}")
            page_items = body.get("result") or []
            items.extend(page_items)

            next_cursor = ((body.get("result_info") or {}).get("cursors") or {}).get("after")
            if not next_cursor:
                break
            if next_cursor in seen_cursors:
                raise CloudflareApiError(f"Detected pagination cursor loop: {next_cursor}")
            seen_cursors.add(next_cursor)
            cursor = next_cursor

        return items

    def wait_bulk_operation(
        self,
        operation_id: str,
        *,
        timeout_seconds: int = DEFAULT_POLL_TIMEOUT_SECONDS,
        initial_interval: float = 1.0,
        max_interval: float = 5.0,
    ) -> dict[str, Any]:
        deadline = time.monotonic() + timeout_seconds
        interval = initial_interval
        path = f"/accounts/{self.account_id}/rules/lists/bulk_operations/{operation_id}"

        while True:
            body = self.request("GET", path)
            result = body.get("result") or {}
            status = result.get("status")
            if status == "completed":
                return result
            if status == "failed":
                raise CloudflareApiError(
                    f"Cloudflare bulk operation {operation_id} failed: {result.get('error') or result}"
                )
            if time.monotonic() >= deadline:
                raise CloudflareApiError(
                    f"Timed out waiting for Cloudflare bulk operation {operation_id} (last status={status})"
                )
            self._sleep(interval)
            interval = min(interval * 1.5, max_interval)

    def add_items(self, list_id: str, items: list[dict[str, str]]) -> str:
        body = self.request("POST", f"/accounts/{self.account_id}/rules/lists/{list_id}/items", items)
        op_id = (body.get("result") or {}).get("operation_id")
        if not op_id:
            raise CloudflareApiError(f"POST items did not return operation_id: {body}")
        return str(op_id)

    def delete_items(self, list_id: str, item_ids: list[str]) -> str:
        payload = {"items": [{"id": item_id} for item_id in item_ids]}
        body = self.request("DELETE", f"/accounts/{self.account_id}/rules/lists/{list_id}/items", payload)
        op_id = (body.get("result") or {}).get("operation_id")
        if not op_id:
            raise CloudflareApiError(f"DELETE items did not return operation_id: {body}")
        return str(op_id)


def chunked(seq: list[Any], size: int) -> list[list[Any]]:
    return [seq[i : i + size] for i in range(0, len(seq), size)]


def sync_list(
    *,
    client: CloudflareClient,
    list_id: str,
    list_path: Path,
    comment: str = "ShameList-HackersIPs",
    dry_run: bool = False,
    max_items: int = DEFAULT_MAX_ITEMS,
    batch_size: int = DEFAULT_BATCH_SIZE,
    max_delete_ratio: float = DEFAULT_MAX_DELETE_RATIO,
    max_delete_count: int = DEFAULT_MAX_DELETE_COUNT,
    allow_large_delete: bool = False,
    poll_timeout_seconds: int = DEFAULT_POLL_TIMEOUT_SECONDS,
) -> dict[str, Any]:
    validation = validate_list_file(list_path, max_items=max_items)
    desired_set = set(validation.entries)

    meta = client.get_list_metadata(list_id)
    kind = meta.get("kind")
    if kind != "ip":
        raise CloudflareApiError(
            f"Refusing to sync list {list_id} ({meta.get('name')!r}): expected kind='ip', got {kind!r}"
        )

    remote_items = client.get_all_list_items(list_id)
    remote_by_ip: dict[str, list[str]] = {}
    for item in remote_items:
        ip_norm = normalize_remote_ip(item["ip"])
        remote_by_ip.setdefault(ip_norm, []).append(item["id"])

    remote_set = set(remote_by_ip.keys())
    to_add = [entry for entry in validation.entries if entry not in remote_set]
    to_delete_ips = sorted(remote_set - desired_set)
    to_delete_ids = [item_id for ip in to_delete_ips for item_id in remote_by_ip[ip]]

    # Also prune duplicate IDs if remote ever held duplicate normalized IPs
    for ip, ids in remote_by_ip.items():
        if ip in desired_set and len(ids) > 1:
            to_delete_ids.extend(ids[1:])

    summary: dict[str, Any] = {
        "list_id": list_id,
        "list_name": meta.get("name"),
        "desired_count": len(desired_set),
        "remote_before_count": len(remote_items),
        "to_add_count": len(to_add),
        "to_delete_count": len(to_delete_ids),
        "to_add_sample": to_add[:20],
        "to_delete_sample": to_delete_ips[:20],
        "dry_run": dry_run,
        "operations": [],
    }

    print(
        f"[INFO] Target Cloudflare list: name={meta.get('name')!r} id={list_id} "
        f"remote={len(remote_items)} desired={len(desired_set)} "
        f"to_add={len(to_add)} to_delete={len(to_delete_ids)}"
    )
    if to_add:
        print(f"[INFO] Additions (first 20): {to_add[:20]}")
    if to_delete_ips:
        print(f"[INFO] Deletions (first 20): {to_delete_ips[:20]}")

    # Safety guardrail against accidental mass deletion
    if (
        not allow_large_delete
        and len(to_delete_ids) > max_delete_count
        and len(remote_items) > 0
        and (len(to_delete_ids) / len(remote_items)) > max_delete_ratio
    ):
        raise RuntimeError(
            f"Safety guardrail triggered: refusing to delete {len(to_delete_ids)}/{len(remote_items)} "
            f"({len(to_delete_ids) / len(remote_items):.1%}) entries (threshold: >{max_delete_count} items "
            f"and >{max_delete_ratio:.0%}). Pass --allow-large-delete to override intentionally."
        )

    if not to_add and not to_delete_ids:
        print(f"[OK] Cloudflare list ${meta.get('name')} is already in sync ({len(desired_set)} items).")
        summary["verified"] = True
        return summary

    if dry_run:
        print("[DRY-RUN] No write operations performed.")
        summary["verified"] = False
        return summary

    def do_add() -> None:
        for batch in chunked(to_add, batch_size):
            payload = [{"ip": ip, "comment": comment} for ip in batch]
            op_id = client.add_items(list_id, payload)
            print(f"[SYNC] Submitted POST batch ({len(batch)} items), operation_id={op_id}")
            client.wait_bulk_operation(op_id, timeout_seconds=poll_timeout_seconds)
            summary["operations"].append({"action": "add", "count": len(batch), "operation_id": op_id})

    def do_delete() -> None:
        for batch in chunked(to_delete_ids, batch_size):
            op_id = client.delete_items(list_id, batch)
            print(f"[SYNC] Submitted DELETE batch ({len(batch)} items), operation_id={op_id}")
            client.wait_bulk_operation(op_id, timeout_seconds=poll_timeout_seconds)
            summary["operations"].append({"action": "delete", "count": len(batch), "operation_id": op_id})

    # Prefer add-first so attackers are never momentarily unblocked, unless near quota ceiling.
    if len(remote_items) + len(to_add) > max_items:
        do_delete()
        do_add()
    else:
        do_add()
        do_delete()

    # Independent post-sync read-back verification
    after_items = client.get_all_list_items(list_id)
    after_set = {normalize_remote_ip(item["ip"]) for item in after_items}
    missing = sorted(desired_set - after_set)
    extra = sorted(after_set - desired_set)
    summary["remote_after_count"] = len(after_items)

    if missing or extra or len(after_items) != len(desired_set):
        raise CloudflareApiError(
            f"Post-sync verification failed: remote_count={len(after_items)}, "
            f"desired_count={len(desired_set)}, missing={missing[:10]}, extra={extra[:10]}"
        )

    summary["verified"] = True
    print(
        f"[OK] Synced and verified Cloudflare list ${meta.get('name')}: "
        f"{len(after_items)} items (+{len(to_add)} / -{len(to_delete_ids)})."
    )
    return summary


def cmd_validate(args: argparse.Namespace) -> int:
    try:
        res = validate_list_file(
            Path(args.list),
            max_items=args.max_items,
            warn_threshold=args.warn_threshold,
        )
    except ValidationError as exc:
        print(f"[FAIL] Validation failed with {len(exc.errors)} error(s):", file=sys.stderr)
        for err in exc.errors[:50]:
            print(f"  - {err}", file=sys.stderr)
        if len(exc.errors) > 50:
            print(f"  ... and {len(exc.errors) - 50} more error(s).", file=sys.stderr)
        return 1

    if res.overlap_warnings:
        print(
            f"[WARN] {len(res.overlap_warnings)} overlapping/subsumed CIDR pair(s) present "
            f"(non-fatal; first 5: {res.overlap_warnings[:5]})",
            file=sys.stderr,
        )
    if res.quota_warning:
        print(f"[WARN] {res.quota_warning}", file=sys.stderr)

    print(
        f"[OK] Validated {args.list}: {len(res.entries)} unique canonical entries "
        f"(IPv4={res.ipv4_count}, IPv6={res.ipv6_count}, quota={args.max_items})."
    )
    return 0


def cmd_sync(args: argparse.Namespace) -> int:
    api_token = os.environ.get("CLOUDFLARE_API_TOKEN", "").strip()
    account_id = (args.account_id or os.environ.get("CLOUDFLARE_ACCOUNT_ID", "")).strip()
    list_id = (args.list_id or os.environ.get("CLOUDFLARE_LIST_ID", "")).strip()
    comment = (args.comment or os.environ.get("CLOUDFLARE_ITEM_COMMENT", "ShameList-HackersIPs")).strip()

    missing_env = []
    if not api_token:
        missing_env.append("CLOUDFLARE_API_TOKEN")
    if not account_id:
        missing_env.append("CLOUDFLARE_ACCOUNT_ID")
    if not list_id:
        missing_env.append("CLOUDFLARE_LIST_ID")
    if missing_env:
        print(f"[FAIL] Missing required configuration: {', '.join(missing_env)}", file=sys.stderr)
        return 1

    client = CloudflareClient(
        api_token=api_token,
        account_id=account_id,
        api_base=args.api_base,
    )
    try:
        sync_list(
            client=client,
            list_id=list_id,
            list_path=Path(args.list),
            comment=comment,
            dry_run=args.dry_run,
            max_items=args.max_items,
            batch_size=args.batch_size,
            allow_large_delete=args.allow_large_delete,
        )
    except (ValidationError, CloudflareApiError, RuntimeError) as exc:
        print(f"[FAIL] {exc}", file=sys.stderr)
        return 1
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Validate ShameList and sync it incrementally to a Cloudflare Custom IP List."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_val = sub.add_parser("validate", help="Validate list file syntax and Cloudflare constraints.")
    p_val.add_argument("--list", default="list", help="Path to IP/CIDR list file (default: list)")
    p_val.add_argument("--max-items", type=int, default=DEFAULT_MAX_ITEMS)
    p_val.add_argument("--warn-threshold", type=int, default=DEFAULT_WARN_THRESHOLD)
    p_val.set_defaults(func=cmd_validate)

    p_sync = sub.add_parser("sync", help="Validate list and incrementally sync to Cloudflare IP List.")
    p_sync.add_argument("--list", default="list", help="Path to IP/CIDR list file (default: list)")
    p_sync.add_argument("--account-id", default=None, help="Cloudflare Account ID (or env CLOUDFLARE_ACCOUNT_ID)")
    p_sync.add_argument("--list-id", default=None, help="Cloudflare List ID (or env CLOUDFLARE_LIST_ID)")
    p_sync.add_argument("--comment", default=None, help="Comment for newly added entries")
    p_sync.add_argument("--api-base", default=DEFAULT_API_BASE)
    p_sync.add_argument("--max-items", type=int, default=DEFAULT_MAX_ITEMS)
    p_sync.add_argument("--batch-size", type=int, default=DEFAULT_BATCH_SIZE)
    p_sync.add_argument("--dry-run", action="store_true", help="Compute and display diff without writing")
    p_sync.add_argument(
        "--allow-large-delete",
        action="store_true",
        help="Override safety guardrail when intentionally deleting >10% and >20 entries",
    )
    p_sync.set_defaults(func=cmd_sync)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
