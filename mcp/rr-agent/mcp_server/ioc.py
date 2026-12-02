"""Extract public indicators and query reputation APIs without uploading files.

The caller must obtain approval for the exact indicators and providers before
calling ``lookup``. Extraction itself is entirely local. Credentials are read
only from the process environment and never included in returned data.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Mapping
from typing import Any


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
PROVIDERS = ("virustotal", "abuseipdb", "malwarebazaar")
_KEY_NAMES = {"virustotal": "VIRUSTOTAL_API_KEY", "abuseipdb": "ABUSEIPDB_API_KEY", "malwarebazaar": "MALWAREBAZAAR_API_KEY"}


def _public_ip(value: str) -> str | None:
    try:
        address = ipaddress.ip_address(value.strip("[]"))
        if address.is_global and not address.is_multicast and not address.is_reserved:
            if getattr(address, "ipv4_mapped", None):
                return _public_ip(str(address.ipv4_mapped))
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


def normalize_item(item: Mapping[str, Any]) -> dict[str, str]:
    """Validate every outbound value; reject extra paths, credentials and URLs."""
    kind = item.get("type", item.get("kind"))
    value = item.get("value")
    if not isinstance(value, str) or len(value) > 253:
        raise ValueError("Invalid IOC value")
    if kind == "ip":
        clean = _public_ip(value)
    elif kind == "domain":
        clean = _domain(value)
    elif kind in {"md5", "sha1", "sha256"}:
        clean = value.lower() if re.fullmatch(r"[a-fA-F0-9]+", value) and _HASHES.get(len(value)) == kind else None
    else:
        clean = None
    if not clean:
        raise ValueError("IOC must be a public IP, public domain or valid file hash")
    return {"type": str(kind), "value": clean}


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
        try:
            clean = normalize_item({"type": kind, "value": value})
        except ValueError:
            return
        found.setdefault((clean["type"], clean["value"]), set()).add(evidence_id)

    def visit(node: Any, field: str, evidence_id: str) -> None:
        if _SECRET_KEY.search(field):
            return
        if isinstance(node, dict):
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
                    hostname = urllib.parse.urlsplit(node).hostname or ""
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


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None  # Never forward API credentials to a redirected host.


class IOCClient:
    """Indicator-only reputation queries. No upload or sample download API exists."""

    def __init__(self, environ: Mapping[str, str] | None = None, *, timeout: float = 15, opener=None):
        self._environ = os.environ if environ is None else environ
        self.timeout = timeout
        self._opener = opener or urllib.request.build_opener(_NoRedirect())

    def available_providers(self) -> list[str]:
        return [provider for provider in PROVIDERS if self._environ.get(_KEY_NAMES[provider])]

    def lookup(self, items: list[dict], providers: list[str] | tuple[str, ...] | None = None) -> list[dict]:
        if len(items) > 100:
            raise ValueError("At most 100 indicators per approved lookup")
        selected = list(providers) if providers is not None else ["virustotal"]
        if not selected or len(selected) != len(set(selected)) or any(p not in PROVIDERS for p in selected):
            raise ValueError("Unknown or duplicate IOC provider")
        clean_items = [normalize_item(item) for item in items]
        results = []
        for item in clean_items:
            for provider in selected:
                base = {"provider": provider, "item": item.copy()}
                key = self._environ.get(_KEY_NAMES[provider])
                if not key:
                    results.append({**base, "status": "unavailable", "reason": "API key is not configured"})
                    continue
                request = self._request(provider, item, key)
                if request is None:
                    results.append({**base, "status": "unsupported"})
                    continue
                try:
                    with self._opener.open(request, timeout=self.timeout) as response:
                        payload = response.read(1024 * 1024 + 1)
                    if len(payload) > 1024 * 1024:
                        raise ValueError("oversized response")
                    data = json.loads(payload)
                    status, shaped = self._shape(provider, data)
                    results.append({**base, "status": status, "data": shaped})
                except urllib.error.HTTPError as exc:
                    results.append({**base, "status": "not_found" if exc.code == 404 else "error", "http_status": exc.code})
                except (OSError, ValueError, TypeError, KeyError):
                    results.append({**base, "status": "error", "reason": "Reputation query failed"})
        return results

    @staticmethod
    def _request(provider: str, item: dict[str, str], key: str):
        kind, value = item["type"], item["value"]
        if provider == "virustotal":
            resource = "ip_addresses" if kind == "ip" else "domains" if kind == "domain" else "files"
            return urllib.request.Request(f"https://www.virustotal.com/api/v3/{resource}/{urllib.parse.quote(value, safe='')}", headers={"x-apikey": key, "Accept": "application/json"})
        if provider == "abuseipdb":
            if kind != "ip":
                return None
            query = urllib.parse.urlencode({"ipAddress": value, "maxAgeInDays": 90})
            return urllib.request.Request("https://api.abuseipdb.com/api/v2/check?" + query, headers={"Key": key, "Accept": "application/json"})
        if kind not in {"md5", "sha1", "sha256"}:
            return None
        body = urllib.parse.urlencode({"query": "get_info", "hash": value}).encode("ascii")
        return urllib.request.Request("https://mb-api.abuse.ch/api/v1/", data=body, headers={"Auth-Key": key, "Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"}, method="POST")

    @staticmethod
    def _shape(provider: str, data: Any) -> tuple[str, dict]:
        if not isinstance(data, dict):
            raise ValueError("Expected JSON object")
        if provider == "virustotal":
            attrs = data.get("data", {}).get("attributes", {})
            keys = ("last_analysis_stats", "last_analysis_date", "reputation", "country", "as_owner", "type_description")
            return "ok", {key: attrs[key] for key in keys if key in attrs}
        if provider == "abuseipdb":
            attrs = data.get("data", {})
            keys = ("abuseConfidenceScore", "countryCode", "totalReports", "numDistinctUsers", "lastReportedAt", "isTor", "isWhitelisted")
            return "ok", {key: attrs[key] for key in keys if key in attrs}
        if data.get("query_status") == "hash_not_found":
            return "not_found", {}
        if data.get("query_status") != "ok":
            return "error", {"query_status": str(data.get("query_status", "unknown"))[:80]}
        rows = data.get("data", [])
        keys = ("sha256_hash", "sha1_hash", "md5_hash", "signature", "file_type", "first_seen", "last_seen", "tags")
        return "ok", {"matches": [{key: row[key] for key in keys if key in row} for row in rows[:10] if isinstance(row, dict)]}
