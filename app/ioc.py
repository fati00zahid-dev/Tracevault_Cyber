"""Local IOC (Indicators of Compromise) watchlist and matching engine.

Indicators live in the SQLite `iocs` table (seeded from
data/ioc_watchlist.json) so admins/investigators can add, edit, enable,
disable, import and export them at runtime. Matching covers hashes,
IPs/CIDRs, domains, keyword/LOLBin/tool strings and file extensions.
Nothing leaves the host — fully local checks for the training lab.
"""
from __future__ import annotations

import ipaddress
import json
import re
import threading
import time
from pathlib import Path

from app.config import DATA_DIR

WATCHLIST_PATH = DATA_DIR / "ioc_watchlist.json"

_cache: dict = {"ts": 0.0, "data": None}
_lock = threading.Lock()
_CACHE_TTL = 1.5  # seconds — keeps per-scan loads cheap without going stale

_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_HASH_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
_DOMAIN_RE = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b", re.I)

# Types scanned as free-text strings (keywords, LOLBins, attack tools).
_TEXT_TYPES = ("keyword", "lolbin", "tool")


def _invalidate() -> None:
    with _lock:
        _cache["ts"] = 0.0
        _cache["data"] = None


def _load_json_fallback() -> dict:
    try:
        data = json.loads(WATCHLIST_PATH.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        data = {"updated": "", "note": "watchlist unavailable", "entries": []}
    return data


def load_watchlist(include_disabled: bool = False) -> dict:
    """Watchlist as a dict with `entries` (type/value/label/severity/source/mitre)."""
    now = time.time()
    with _lock:
        if _cache["data"] is not None and now - _cache["ts"] < _CACHE_TTL \
                and _cache["disabled"] == include_disabled:
            return _cache["data"]
    data = None
    try:
        from app import db as db_mod
        conn = db_mod.connect()
        try:
            sql = "SELECT * FROM iocs" + ("" if include_disabled else
                                         " WHERE enabled = 1") + " ORDER BY id"
            rows = conn.execute(sql).fetchall()
            updated = conn.execute(
                "SELECT COALESCE(MAX(created),'') AS u FROM iocs").fetchone()["u"]
        finally:
            conn.close()
        entries = [{
            "id": r["id"], "type": r["ioc_type"], "value": r["value"],
            "label": r["label"], "severity": r["severity"], "source": r["source"],
            "note": r["note"], "mitre": r["mitre"], "enabled": bool(r["enabled"]),
            "builtin": bool(r["builtin"]), "created": r["created"],
        } for r in rows]
        if entries:
            data = {"updated": updated[:10] if updated else "",
                    "note": ("Local IOC database — built-in indicators plus analyst-added "
                             "entries. Severity LOW/MEDIUM/HIGH/CRITICAL, MITRE ATT&CK technique "
                             "IDs. Checks run entirely on this host."),
                    "entries": entries}
    except Exception:
        data = None
    if data is None:
        data = _load_json_fallback()
        if include_disabled:
            for e in data.get("entries", []):
                e.setdefault("enabled", True)
    with _lock:
        _cache.update(ts=now, data=data, disabled=include_disabled)
    return data


def _valid_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _ip_in_entry(ip: str, entry_value: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if "/" in entry_value:
        try:
            return addr in ipaddress.ip_network(entry_value, strict=False)
        except ValueError:
            return False
    return str(addr) == entry_value


def _entry(e: dict, matched_on: str) -> dict:
    return {
        "type": e.get("type", ""),
        "value": e.get("value", ""),
        "label": e.get("label", ""),
        "severity": e.get("severity", "medium"),
        "source": e.get("source", ""),
        "mitre": e.get("mitre", ""),
        "matched_on": matched_on,
    }


def match_hash(digest: str) -> list[dict]:
    digest = (digest or "").strip().lower()
    if len(digest) != 64:
        return []
    return [_entry(e, digest) for e in load_watchlist().get("entries", [])
            if e.get("type") == "hash" and str(e.get("value", "")).lower() == digest]


def match_ip(ip: str) -> list[dict]:
    if not _valid_ip(ip):
        return []
    return [_entry(e, ip) for e in load_watchlist().get("entries", [])
            if e.get("type") == "ip" and _ip_in_entry(ip, str(e.get("value", "")))]


def match_domain(domain: str) -> list[dict]:
    domain = (domain or "").strip().lower().rstrip(".")
    if not domain:
        return []
    return [_entry(e, domain) for e in load_watchlist().get("entries", [])
            if e.get("type") == "domain" and str(e.get("value", "")).lower() == domain]


def match_text_strings(text: str) -> list[dict]:
    """Keywords, LOLBins and attack-tool strings."""
    if not text:
        return []
    low = text.lower()
    hits = []
    for e in load_watchlist().get("entries", []):
        if e.get("type") not in _TEXT_TYPES:
            continue
        kw = str(e.get("value", "")).lower()
        if kw and kw in low:
            hits.append(_entry(e, kw))
    return hits


# Backwards-compatible alias used by older call sites.
match_keywords = match_text_strings


def match_filename(name: str) -> list[dict]:
    """Ransomware / suspicious file extensions matched against a file name."""
    if not name:
        return []
    low = name.lower()
    hits = []
    for e in load_watchlist().get("entries", []):
        if e.get("type") != "extension":
            continue
        ext = str(e.get("value", "")).lower()
        if ext and low.endswith(ext):
            hits.append(_entry(e, ext))
    return hits


def check_text(text: str) -> dict:
    """Scan free text for hashes, IPs, domains and text indicators."""
    if not isinstance(text, str):
        text = "" if text is None else str(text)
    matches: list[dict] = []
    seen: set = set()

    def add(items):
        for m in items:
            key = (m["type"], m["value"].lower())
            if key not in seen:
                seen.add(key)
                matches.append(m)

    for h in set(_HASH_RE.findall(text)):
        add(match_hash(h))
    for ip in set(_IP_RE.findall(text)):
        if _valid_ip(ip):
            add(match_ip(ip))
    for d in set(_DOMAIN_RE.findall(text)):
        add(match_domain(d))
    add(match_text_strings(text))

    return {
        "matches": matches,
        "scanned": {
            "hashes": len(set(_HASH_RE.findall(text))),
            "ips": len([i for i in set(_IP_RE.findall(text)) if _valid_ip(i)]),
            "domains": len(set(_DOMAIN_RE.findall(text))),
        },
    }


def check_evidence(baseline_hash: str, name: str, data: bytes) -> list[dict]:
    """Registration-time scan: hash IOC + extension + text/keyword/IP scan."""
    matches: list[dict] = []
    seen: set = set()

    def add(items):
        for m in items:
            key = (m["type"], m["value"].lower())
            if key not in seen:
                seen.add(key)
                matches.append(m)

    add(match_hash(baseline_hash))
    add(match_filename(name))
    try:
        text = data[:1_000_000].decode("utf-8", errors="replace")
    except Exception:
        text = ""
    if name:
        add(match_text_strings(name))
    add(check_text(text)["matches"])
    return matches
