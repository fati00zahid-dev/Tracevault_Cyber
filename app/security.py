"""Cryptographic and session primitives.

- Passwords: Argon2id (salted, per-password random salt embedded in the hash).
- Sessions: random bearer tokens stored only as SHA-256 digests server-side;
  delivered both as an HttpOnly cookie and (compatibility fallback) in the
  login response for sandboxed preview frames.
- Evidence at rest: optional AES-256-GCM with a key from the environment.
- Reports: HMAC-SHA256 over a canonical JSON encoding.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import math
import mimetypes
import secrets
import time
from collections import Counter
from datetime import datetime, timezone

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.config import cfg

# Argon2id — salt is generated per password and embedded in the encoded hash.
_ph = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=2, hash_len=32, salt_len=16)
_dummy_hash: str | None = None


def hash_password(password: str) -> str:
    return _ph.hash(password)


def verify_password(digest: str, password: str) -> bool:
    """Constant-work password check (a dummy hash is verified for unknown users)."""
    global _dummy_hash
    if not digest:
        if _dummy_hash is None:
            _dummy_hash = hash_password(secrets.token_urlsafe(16))
        try:
            _ph.verify(_dummy_hash, password)
        except (VerifyMismatchError, InvalidHashError):
            pass
        return False
    try:
        return _ph.verify(digest, password)
    except (VerifyMismatchError, InvalidHashError):
        return False


# --------------------------------------------------------------------------
# Time / encoding helpers
# --------------------------------------------------------------------------
def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def canonical(obj) -> str:
    """Deterministic JSON encoding used for hash chains and signatures."""
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False, sort_keys=False)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def token_digest(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def hmac_sha256_hex(key: bytes, message: str) -> str:
    return hmac.new(key, message.encode("utf-8"), hashlib.sha256).hexdigest()


def constant_time_equal(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


# --------------------------------------------------------------------------
# Sessions
# --------------------------------------------------------------------------
def new_session_token() -> str:
    return secrets.token_urlsafe(32)


def create_session(conn, username: str, ip: str = "", user_agent: str = "",
                   step_up_until: int = 0) -> tuple[str, int]:
    """Create a session row; returns (raw token, expires unix ts)."""
    token = new_session_token()
    expires = int(time.time()) + cfg.session_ttl_hours * 3600
    now = utc_now()
    conn.execute(
        "INSERT INTO sessions(token_digest, name, created, expires, ip, user_agent,"
        " step_up_until) VALUES (?,?,?,?,?,?,?)",
        (token_digest(token), username, now, expires, ip or "", user_agent or "",
         int(step_up_until)),
    )
    return token, expires


def resolve_session(conn, token: str) -> "sqlite3.Row | None":
    if not token:
        return None
    return conn.execute(
        "SELECT u.*, s.expires, s.step_up_until, s.ip, s.user_agent,"
        " s.token_digest FROM sessions s "
        "JOIN users u ON u.name = s.name WHERE s.token_digest = ? AND s.expires > ?",
        (token_digest(token), int(time.time())),
    ).fetchone()


def step_up_active(row) -> bool:
    """True when the session recently re-authenticated for privileged actions."""
    try:
        until = int(row["step_up_until"] or 0)
    except (KeyError, IndexError, TypeError):
        return False
    return until > int(time.time())


def grant_step_up(conn, token: str, seconds: int = 300) -> int:
    until = int(time.time()) + int(seconds)
    conn.execute("UPDATE sessions SET step_up_until = ? WHERE token_digest = ?",
                 (until, token_digest(token)))
    return until


def revoke_session(conn, token: str) -> None:
    conn.execute("DELETE FROM sessions WHERE token_digest = ?",
                 (token_digest(token),))


def revoke_session_by_digest(conn, digest: str) -> bool:
    cur = conn.execute("DELETE FROM sessions WHERE token_digest = ?", (digest,))
    return cur.rowcount > 0


def list_active_sessions(conn) -> list[dict]:
    """Active sessions with device metadata for the admin panel."""
    now = int(time.time())
    rows = conn.execute(
        "SELECT s.token_digest AS digest, s.name, u.role, s.created, s.expires,"
        " s.ip, s.user_agent, s.step_up_until "
        "FROM sessions s JOIN users u ON u.name = s.name "
        "WHERE s.expires > ? ORDER BY s.created DESC", (now,)).fetchall()
    return [dict(r) for r in rows]


def record_login_device(conn, username: str, ip: str, user_agent: str,
                        success: bool = True) -> None:
    conn.execute(
        "INSERT INTO login_history(username, ip, user_agent, ts, success) VALUES (?,?,?,?,?)",
        (username, ip or "", user_agent or "", int(time.time()), 1 if success else 0))


def is_known_device(conn, username: str, ip: str, user_agent: str) -> bool:
    """Has this user ever succeeded from this exact (ip, user-agent) pair?"""
    row = conn.execute(
        "SELECT 1 FROM login_history WHERE username = ? AND ip = ? AND user_agent = ?"
        " AND success = 1 LIMIT 1",
        (username, ip or "", user_agent or "")).fetchone()
    return row is not None


def had_prior_logins(conn, username: str) -> bool:
    row = conn.execute(
        "SELECT 1 FROM login_history WHERE username = ? AND success = 1 LIMIT 1",
        (username,)).fetchone()
    return row is not None


def other_active_devices(conn, username: str, exclude_digest: str = "") -> list[dict]:
    """Active sessions for this user on different (ip, user-agent) devices."""
    now = int(time.time())
    rows = conn.execute(
        "SELECT ip, user_agent FROM sessions WHERE name = ? AND expires > ?"
        " AND token_digest != ?", (username, now, exclude_digest or "")).fetchall()
    seen, out = set(), []
    for r in rows:
        key = (r["ip"], r["user_agent"])
        if key not in seen:
            seen.add(key)
            out.append({"ip": r["ip"], "user_agent": r["user_agent"]})
    return out


def revoke_user_sessions(conn, username: str) -> int:
    cur = conn.execute("DELETE FROM sessions WHERE name = ?", (username,))
    return cur.rowcount


def purge_expired_sessions(conn) -> None:
    conn.execute("DELETE FROM sessions WHERE expires <= ?", (int(time.time()),))


# --------------------------------------------------------------------------
# Login brute-force protection (per-username rate limiting + lockout)
# --------------------------------------------------------------------------
def login_state(conn, username: str) -> dict:
    """Inspect recent failed attempts; returns lockout state without mutating."""
    now = int(time.time())
    window_start = now - cfg.login_window_seconds
    rows = conn.execute(
        "SELECT ts FROM login_attempts WHERE username = ? AND success = 0 AND ts > ? ORDER BY ts",
        (username, window_start),
    ).fetchall()
    failures = [r["ts"] for r in rows]
    if len(failures) >= cfg.login_max_attempts:
        locked_until = failures[-1] + cfg.login_lockout_seconds
        if now < locked_until:
            return {"locked": True, "retry_after": locked_until - now, "failures": len(failures)}
    return {"locked": False, "retry_after": 0, "failures": len(failures)}


def record_login_attempt(conn, username: str, ip: str, success: bool) -> dict:
    """Record an attempt; on success clear counters. Returns state after write."""
    now = int(time.time())
    conn.execute(
        "INSERT INTO login_attempts(username, ip, ts, success) VALUES (?,?,?,?)",
        (username, ip, now, 1 if success else 0),
    )
    if success:
        conn.execute("DELETE FROM login_attempts WHERE username = ?", (username,))
        return {"locked": False, "retry_after": 0, "failures": 0}
    # Keep only the current window.
    conn.execute(
        "DELETE FROM login_attempts WHERE username = ? AND ts <= ?",
        (username, now - cfg.login_window_seconds),
    )
    state = login_state(conn, username)
    return state


# --------------------------------------------------------------------------
# Entropy / metadata
# --------------------------------------------------------------------------
def shannon_entropy(data: bytes) -> float:
    """Shannon entropy in bits/byte (0..8) — high values suggest packed/encrypted content."""
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


_MAGIC = [
    (b"\x89PNG\r\n\x1a\n", "image/png"),
    (b"%PDF-", "application/pdf"),
    (b"PK\x03\x04", "application/zip"),
    (b"\xff\xd8\xff", "image/jpeg"),
    (b"GIF87a", "image/gif"),
    (b"GIF89a", "image/gif"),
    (b"\x7fELF", "application/x-executable"),
    (b"\xd4\xc3\xb2\xa1", "application/vnd.tcpdump.pcap"),
    (b"\xa1\xb2\xc3\xd4", "application/vnd.tcpdump.pcap"),
    (b"\x0a\x0d\x0d\x0a", "application/vnd.tcpdump.pcapng"),
    (b"\x1f\x8b", "application/gzip"),
    (b"SQLite format 3\x00", "application/x-sqlite3"),
    (b"MZ", "application/x-dos-executable"),
    (b"\xca\xfe\xba\xbe", "application/x-mach-binary"),
    (b"\xfe\xed\xfa\xce", "application/x-mach-binary"),
    (b"\xcf\xfa\xed\xfe", "application/x-mach-binary"),
]


def sniff_mime(filename: str, data: bytes) -> str:
    """MIME type from magic bytes first, then filename extension, then sniffing."""
    head = data[:16]
    for magic, mime in _MAGIC:
        if data.startswith(magic):
            if mime in ("application/zip",) and data[:4] == b"PK\x03\x04":
                if len(data) > 30 and data[30:34] == b"word":
                    return "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
                return mime
            return mime
    if data[:4] == b"RIFF" and len(data) >= 12:
        fourcc = data[8:12]
        if fourcc == b"WEBP":
            return "image/webp"
        if fourcc == b"WAVE":
            return "audio/wav"
    guessed, _ = mimetypes.guess_type(filename or "")
    if guessed:
        return guessed
    try:
        data[:4096].decode("utf-8")
        return "text/plain"
    except UnicodeDecodeError:
        return "application/octet-stream"


def looks_like_text(data: bytes) -> bool:
    try:
        data[:4096].decode("utf-8")
        return True
    except UnicodeDecodeError:
        return False


# --------------------------------------------------------------------------
# AES-256-GCM encryption at rest
# --------------------------------------------------------------------------
def aes_gcm_seal(key: bytes, plaintext: bytes) -> bytes:
    """Returns nonce(12) || tag(16) || ciphertext."""
    nonce = secrets.token_bytes(12)
    ct = AESGCM(key).encrypt(nonce, plaintext, b"tracevault-evidence-v2")
    return nonce + ct


def aes_gcm_open(key: bytes, blob: bytes) -> bytes:
    if len(blob) < 28:
        raise ValueError("encrypted blob too short")
    nonce, ct = blob[:12], blob[12:]
    return AESGCM(key).decrypt(nonce, ct, b"tracevault-evidence-v2")


def evidence_bytes(row) -> bytes:
    """Return plaintext bytes for an evidence row (decrypting when needed)."""
    data = bytes(row["payload"])
    if row["encrypted"]:
        data = aes_gcm_open(cfg.evidence_aes_key, data)
    return data
