"""Extract observed public indicators and read their stored reputation through show."""
from __future__ import annotations

import ipaddress
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from .rrudrok_cli import CLIError


STORED_REPUTATION_LOOKUP = "저장된 IoC 평판 조회 (kkrow show indicators)"
REPUTATION_NOT_STORED = "저장된 IoC 평판이 없습니다 (kkrow ioc search 실행 후 다시 조회하세요)"
_SECRET_KEY = re.compile(r"secret|token|password|credential|authorization|api[_-]?key|private[_-]?key", re.I)
_HASHES = {32: "md5", 40: "sha1", 64: "sha256"}
_HASH_FIELD = re.compile(r"(?:^|_)(?:md5|sha1|sha256|hash|digest)(?:_|$)", re.I)
_DOMAIN_FIELD = re.compile(r"domain|hostname|dns|server_name|url|uri|remote_host|destination_host|peer_host", re.I)
_IPV4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
_IPV6 = re.compile(r"(?<![\w:])(?:[0-9a-fA-F]{0,4}:){2,}[0-9a-fA-F:.]{0,39}(?![\w:])")
_DOMAIN = re.compile(r"(?=.{1,253}\Z)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\Z")
_PRIVATE_SUFFIXES = (".local", ".internal", ".localhost", ".invalid", ".test", ".example", ".onion", ".svc")
# Rule metadata rrudrok writes, not something seen in memory: an ATT&CK row's
# technique.url made attack.mitre.org the only "public indicator" (12-01 RS01).
# rrudrok v13 also hashes its own records (a code unit's stored detail, the
# machine code of a function, a dossier): not file contents seen in memory.
_REFERENCE_KEYS = frozenset({"technique", "techniques", "detail_sha256", "machine_code_sha256", "summary_sha256",
                             "catalog_sha256", "basis"})


def _public_ip(value: str) -> str | None:
    try:
        address = ipaddress.ip_address(value.strip().strip("[]"))
        address = getattr(address, "ipv4_mapped", None) or address
        if address.is_global and not address.is_multicast and not address.is_reserved:
            return str(address)
    except ValueError:
        pass
    return None


def _domain(value: str) -> str | None:
    value = value.strip().lower().rstrip(".")
    if value.endswith(_PRIVATE_SUFFIXES) or value in {"localhost", "cluster.local"}:
        return None
    if value in {"example.com", "example.net", "example.org"} or value.endswith((".example.com", ".example.net", ".example.org")):
        return None
    return value if _DOMAIN.fullmatch(value) else None


def _indicator_key(kind, value) -> tuple[str, str] | None:
    if not isinstance(value, str) or len(value) > 253:
        return None
    if kind == "ip":
        clean = _public_ip(value)
    elif kind == "domain":
        clean = _domain(value)
    elif kind in ("md5", "sha1", "sha256"):
        clean = value.lower() if re.fullmatch(r"[a-fA-F0-9]+", value) and _HASHES.get(len(value)) == kind else None
    else:
        clean = None
    return (kind, clean) if clean else None


def normalize_item(item: Mapping[str, Any]) -> dict[str, str]:
    """Validate the requested public indicator and keep only its type and value."""
    key = _indicator_key(item.get("type", item.get("kind")), item.get("value"))
    if key is None:
        raise ValueError("IOC must be a public IP, public domain or valid file hash")
    return {"type": key[0], "value": key[1]}


def _target_key(row):
    target = row.get("lookup_target")
    if isinstance(target, dict) and target.get("kind") in ("ip", "domain"):
        return _indicator_key(target["kind"], target.get("value"))


def private_ips(value: Any) -> list[str]:
    """Internal addresses seen in a result (not sent anywhere): said, so "none public" is not read as "none"."""
    seen: list[str] = []

    def visit(node: Any, field: str) -> None:
        if _SECRET_KEY.search(field):
            return
        if isinstance(node, dict):
            for key, item in node.items():
                visit(item, str(key))
        elif isinstance(node, list):
            for item in node:
                visit(item, field)
        elif isinstance(node, str) and len(node) <= 65536:
            for match in _IPV4.finditer(node):
                try:
                    address = ipaddress.ip_address(match.group())
                except ValueError:
                    continue
                if not address.is_global and not address.is_loopback and not address.is_unspecified:
                    seen.append(str(address))
    visit(value, "")
    return seen


def extract_iocs(evidence: list[dict]) -> list[dict]:
    """Extract from evidence payloads, excluding result hashes and secret fields."""
    found: dict[tuple[str, str], set[str]] = {}

    def add(kind: str, value: str, evidence_id: str) -> None:
        key = _indicator_key(kind, value)
        if key:
            found.setdefault(key, set()).add(evidence_id)

    def visit(node: Any, field: str, evidence_id: str) -> None:
        if _SECRET_KEY.search(field):
            return
        if isinstance(node, dict):
            if "indicator_kind" in node and "indicator_value" in node:
                target = _target_key(node)
                if target:
                    found.setdefault(target, set()).add(evidence_id)
                kind, value = node["indicator_kind"], node["indicator_value"]
                if kind == "url" and not target and isinstance(value, str) and "://" in value:
                    visit(value, "url", evidence_id)
                elif kind != "url":
                    add(kind, value, evidence_id)
                return
            for key, value in node.items():
                if key not in _REFERENCE_KEYS:
                    visit(value, str(key), evidence_id)
        elif isinstance(node, list):
            for value in node:
                visit(value, field, evidence_id)
        elif isinstance(node, str) and len(node) <= 65536:
            if "://" in node:
                # Only a URL's host is an indicator. Credentials and query
                # tokens may coincidentally contain public-looking IPs.
                try:
                    hostname = urlsplit(node).hostname or ""
                except ValueError:
                    return
                add("ip", hostname, evidence_id)
                if _DOMAIN_FIELD.search(field):
                    add("domain", hostname, evidence_id)
                return
            if _HASH_FIELD.search(field) and re.fullmatch(r"[0-9a-fA-F]+", node) and len(node) in _HASHES:
                add(_HASHES[len(node)], node, evidence_id)
            for match in _IPV4.finditer(node):
                add("ip", match.group(), evidence_id)
            for match in _IPV6.finditer(node):
                add("ip", match.group(), evidence_id)
            if _DOMAIN_FIELD.search(field):
                add("domain", node, evidence_id)

    for entry in evidence:
        evidence_id = str(entry.get("id", ""))
        if evidence_id:
            visit(entry.get("data", {}), "", evidence_id)
    return [{"type": kind, "value": value, "evidence_ids": sorted(ids)} for (kind, value), ids in sorted(found.items())]


def indicator_pages(cli, run_dir):
    """Yield each native indicators page once, advancing by the actual row count."""
    offset = 0
    while True:
        page = cli.show_page(run_dir, "indicators", limit=200, offset=offset)
        if not isinstance(page, dict) or not isinstance(page.get("items"), list):
            raise CLIError("show indicators returned an invalid page")
        rows = page["items"]
        has_more = page.get("has_more")
        if page.get("offset") != offset or type(has_more) is not bool or (has_more and not rows):
            raise CLIError("show indicators returned inconsistent pagination metadata")
        yield rows
        if not has_more:
            return
        offset += len(rows)


@dataclass
class _Observations:
    count: int = 0
    nodes: set[str] = field(default_factory=set)
    pods: set[str] = field(default_factory=set)
    reputation: dict | None = None
    target: tuple[str, str] | None = None

    def observe(self, row, target):
        self.count += 1
        if row.get("node_id"):
            self.nodes.add(row["node_id"])
        if row.get("pod_uid"):
            self.pods.add(row["pod_uid"])
        # Rust joins at most one stored report per normalized target.
        if self.reputation is None and isinstance(row.get("reputation"), dict):
            self.reputation = row["reputation"]
            self.target = target

    def result(self):
        if not self.count:
            return {"status": "not_found", "reason": "not_in_indicators"}
        data = {"indicator_count": self.count, "nodes": sorted(self.nodes), "pods": sorted(self.pods)}
        if self.reputation is None:
            return {"status": "unavailable", "reason": "reputation_not_stored", "data": data,
                    "error": "analysis.db에 이 지표의 평판이 없습니다. kkrow ioc search는 공개 IP와 도메인의 평판을 수집합니다."}
        stats = self.reputation["last_analysis_stats"]
        data.update(last_analysis_stats=stats, last_analysis_date=self.reputation.get("last_analysis_date"),
                    fetched_at=self.reputation["fetched_at"],
                    lookup_target={"kind": self.target[0], "value": self.target[1]} if self.target else None)
        for name in ("malicious", "suspicious", "harmless", "undetected", "timeout"):
            if name in stats:
                data[name] = stats[name]
        return {"status": "ok", "provider": "virustotal", "data": data}


class IOCClient:
    """Read the current run's observations and stored VirusTotal reports."""

    def __init__(self, cli=None, run_dir=None):
        self.cli = cli
        self.run_dir = run_dir

    def lookup(self, items: list[dict]) -> list[dict]:
        if len(items) > 100:
            raise ValueError("At most 100 indicators per approved lookup")
        results = []
        observations = {}
        for requested in items:
            item = normalize_item(requested)
            kind, value = item["type"], item["value"]
            results.append({"kind": kind, "value": value, "item": item,
                            "source": "show_indicators", "provider": "show_indicators"})
            observations[(kind, value)] = _Observations()
        if not results:
            return []
        if self.cli is None or self.run_dir is None:
            return [{**row, "status": "unavailable", "reason": "missing_run_context",
                     "error": "저장된 평판을 읽으려면 CLI와 분석 결과 폴더가 필요합니다."} for row in results]

        try:
            for rows in indicator_pages(self.cli, self.run_dir):
                for row in rows:
                    target = _target_key(row)
                    if target in observations:
                        observations[target].observe(row, target)
                    direct = _indicator_key(row["indicator_kind"], row["indicator_value"])
                    if direct != target and direct in observations:
                        observations[direct].observe(row, target)
        except CLIError as exc:
            return [{**row, "status": "error", "error": str(exc)} for row in results]
        for row in results:
            row.update(observations[(row["kind"], row["value"])].result())
        return results
