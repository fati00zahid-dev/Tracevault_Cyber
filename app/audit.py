"""Hash-chained, append-only custody audit trail.

Every event stores prev_hash -> hash where
    hash = SHA-256(canonical JSON [prev_hash, ts, action, actor, role, target,
                                  reason, previous_custodian, new_custodian, detail])
SQLite triggers reject UPDATE/DELETE on the audit table, so the ledger is
append-only; chain verification re-derives every link to detect tampering.
"""
from __future__ import annotations

import hashlib
import sqlite3

from app.security import canonical, utc_now

GENESIS = "0" * 64

# Actions surfaced in the Security Alerts feed.
ALERT_ACTIONS = {
    "FAILED_LOGIN": ("high", "Failed sign-in attempt"),
    "LOGIN_LOCKOUT": ("critical", "Account lockout triggered"),
    "UNAUTHORIZED_ACTION_ATTEMPT": ("critical", "Unauthorized action blocked (RBAC 403)"),
    "IOC_MATCH": ("high", "IOC watchlist match"),
    "TWOFA_FAILURE": ("high", "Invalid 2FA code attempt"),
    "TWOFA_LOCKOUT": ("critical", "2FA lockout triggered"),
    "LOGIN_NEW_DEVICE": ("high", "Login from a new device / IP"),
    "CONCURRENT_SESSION_ALERT": ("high", "Concurrent suspicious sessions"),
    "STEP_UP_DENIED": ("high", "Privileged action blocked — step-up required"),
}
TAMPER_ACTION = ("VERIFIED_INTEGRITY", "TAMPERED")


def _digest(prev_hash: str, ts: str, action: str, actor: str, role: str,
            target: str, reason: str, prev_cust: str, new_cust: str, detail: str) -> str:
    payload = canonical([prev_hash, ts, action, actor, role, target,
                         reason, prev_cust, new_cust, detail])
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def append(conn: sqlite3.Connection, action: str, actor: str, role: str, target: str,
           reason: str = "", prev_custodian: str = "", new_custodian: str = "",
           detail=None) -> int:
    """Append one event to the ledger. Inside an explicit transaction the insert
    joins that transaction; outside one it autocommits (security events raised
    on failed requests must persist even though the request is rejected)."""
    row = conn.execute("SELECT hash FROM audit ORDER BY id DESC LIMIT 1").fetchone()
    prev_hash = row["hash"] if row else GENESIS
    ts = utc_now()
    detail_str = canonical(detail) if detail else ""
    digest = _digest(prev_hash, ts, action, actor, role, target, reason,
                     prev_custodian, new_custodian, detail_str)
    cur = conn.execute(
        "INSERT INTO audit(ts, action, actor, role, target, reason, previous_custodian,"
        " new_custodian, detail, prev_hash, hash) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        (ts, action, actor, role, target, reason, prev_custodian, new_custodian,
         detail_str, prev_hash, digest),
    )
    return int(cur.lastrowid)


def read_events(conn: sqlite3.Connection, action: str = "", actor: str = "",
                target: str = "", q: str = "", limit: int = 200) -> list[dict]:
    sql = "SELECT * FROM audit"
    where, args = [], []
    if action:
        where.append("action = ?")
        args.append(action)
    if actor:
        where.append("actor = ?")
        args.append(actor)
    if target:
        where.append("target = ?")
        args.append(target)
    if q:
        where.append("(action LIKE ? OR actor LIKE ? OR target LIKE ? OR reason LIKE ?"
                     " OR previous_custodian LIKE ? OR new_custodian LIKE ? OR detail LIKE ?)")
        like = f"%{q}%"
        args.extend([like] * 7)
    if where:
        sql += " WHERE " + " AND ".join(where)
    sql += " ORDER BY id DESC LIMIT ?"
    args.append(max(1, min(int(limit or 200), 2000)))
    return [dict(r) for r in conn.execute(sql, tuple(args)).fetchall()]


def distinct_actions(conn: sqlite3.Connection) -> list[str]:
    return [r["action"] for r in conn.execute(
        "SELECT DISTINCT action FROM audit ORDER BY action").fetchall()]


def verify_chain(rows: list[dict]) -> dict:
    """Validate prev_hash -> hash links. Rows must be ordered by id ASCENDING."""
    prev = GENESIS
    for row in rows:
        if row["prev_hash"] != prev:
            return {"valid": False, "checked": len(rows), "broken_id": row["id"],
                    "reason": f"Broken link at event #{row['id']}: prev_hash does not match "
                              f"the previous event's hash"}
        expected = _digest(row["prev_hash"], row["ts"], row["action"], row["actor"],
                           row["role"], row["target"], row["reason"],
                           row["previous_custodian"], row["new_custodian"], row["detail"])
        if row["hash"] != expected:
            return {"valid": False, "checked": len(rows), "broken_id": row["id"],
                    "reason": f"Hash mismatch at event #{row['id']}: stored digest does not "
                              f"match the re-computed digest (content was modified)"}
        prev = row["hash"]
    return {"valid": True, "checked": len(rows), "broken_id": None, "reason": ""}


def chain_status(conn: sqlite3.Connection) -> dict:
    rows = [dict(r) for r in conn.execute("SELECT * FROM audit ORDER BY id").fetchall()]
    return verify_chain(rows)


_SEVERITY_ORDER = ["low", "medium", "high", "critical"]


def alert_info(action: str, detail: str) -> tuple[str, str]:
    """(severity, label) for a security-relevant ledger event."""
    if action == "IOC_MATCH":
        severity = "high"
        try:
            import json as _json
            matches = _json.loads(detail or "{}").get("matches", [])
            levels = [m.get("severity", "medium") for m in matches]
            if levels:
                severity = max(levels,
                               key=lambda s: _SEVERITY_ORDER.index(s)
                               if s in _SEVERITY_ORDER else 1)
        except Exception:
            pass
        return severity, "IOC watchlist match"
    if action in ALERT_ACTIONS:
        return ALERT_ACTIONS[action]
    if action == TAMPER_ACTION[0] and TAMPER_ACTION[1] in (detail or ""):
        return "critical", "Evidence tampering detected"
    return "medium", action
