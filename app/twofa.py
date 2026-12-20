"""Two-Factor Authentication (TOTP) helpers — RFC 6238 via pyotp.

Admin accounts can enrol a authenticator app (Google Authenticator / Authy):
a base32 secret + otpauth:// QR, one-time backup recovery codes, and a
6-digit code required at login. Failed codes are rate-limited per user.
"""
from __future__ import annotations

import base64
import hashlib
import io
import json
import secrets
import time

import pyotp

from app.config import cfg

WINDOW = 1          # ±1 time step tolerance (30s steps)
MAX_ATTEMPTS = 5    # failed codes before short lockout
ATTEMPT_WINDOW = 900  # seconds


def generate_secret() -> str:
    return pyotp.random_base32()


def otpauth_uri(secret: str, username: str) -> str:
    return pyotp.totp.TOTP(secret).provisioning_uri(
        name=username, issuer_name="TraceVault")


def qr_data_uri(secret: str, username: str) -> str:
    import qrcode
    img = qrcode.make(otpauth_uri(secret, username))
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return "data:image/png;base64," + base64.b64encode(buf.getvalue()).decode()


def verify_totp(secret: str, code: str) -> bool:
    if not secret or not code:
        return False
    code = "".join(ch for ch in str(code) if ch.isdigit())
    if len(code) != 6:
        return False
    try:
        return bool(pyotp.TOTP(secret).verify(code, valid_window=WINDOW))
    except Exception:
        return False


def issue_backup_codes(n: int = 10) -> list[str]:
    """One-time recovery codes — shown once, stored only as SHA-256 digests."""
    return [secrets.token_hex(4) + "-" + secrets.token_hex(4) for _ in range(n)]


def hash_code(code: str) -> str:
    return hashlib.sha256(code.strip().lower().encode("utf-8")).hexdigest()


def consume_backup_code(codes_json: str, code: str) -> tuple[bool, str]:
    """Mark a backup code used. Returns (ok, updated_codes_json)."""
    try:
        codes = json.loads(codes_json or "[]")
    except ValueError:
        return False, codes_json
    target = hash_code(code)
    for c in codes:
        if isinstance(c, dict) and c.get("hash") == target and not c.get("used"):
            c["used"] = True
            c["used_at"] = int(time.time())
            return True, json.dumps(codes)
    return False, codes_json


def try_login_code(codes_json: str, secret: str, code: str) -> tuple[bool, str, str]:
    """Verify a TOTP code, falling back to a single-use backup code.
    Returns (ok, how, updated_recovery_json)."""
    if verify_totp(secret, code):
        return True, "totp", codes_json
    ok, updated = consume_backup_code(codes_json, code)
    if ok:
        return True, "backup", updated
    return False, "", codes_json


# --------------------------------------------------------------------------
# Rate limiting for failed 2FA attempts (per username)
# --------------------------------------------------------------------------
def twofa_locked(conn, username: str) -> dict:
    now = int(time.time())
    rows = conn.execute(
        "SELECT ts FROM twofa_attempts WHERE username = ? AND success = 0 AND ts > ?",
        (username, now - ATTEMPT_WINDOW)).fetchall()
    failures = [r["ts"] for r in rows]
    if len(failures) >= MAX_ATTEMPTS:
        locked_until = failures[-1] + ATTEMPT_WINDOW
        if now < locked_until:
            return {"locked": True, "retry_after": locked_until - now,
                    "failures": len(failures)}
    return {"locked": False, "retry_after": 0, "failures": len(failures)}


def record_twofa_attempt(conn, username: str, success: bool) -> dict:
    now = int(time.time())
    conn.execute("INSERT INTO twofa_attempts(username, ts, success) VALUES (?,?,?)",
                 (username, now, 1 if success else 0))
    if success:
        conn.execute("DELETE FROM twofa_attempts WHERE username = ?", (username,))
        return {"locked": False, "retry_after": 0, "failures": 0}
    conn.execute("DELETE FROM twofa_attempts WHERE username = ? AND ts <= ?",
                 (username, now - ATTEMPT_WINDOW))
    return twofa_locked(conn, username)


# --------------------------------------------------------------------------
# Pending 2FA challenges (password OK, code not yet supplied)
# --------------------------------------------------------------------------
def issue_pending(conn, username: str, ip: str, ua: str) -> tuple[str, int]:
    from app.security import token_digest
    token = secrets.token_urlsafe(24)
    now = int(time.time())
    expires = now + 300
    conn.execute("DELETE FROM pending_2fa WHERE expires < ?", (now,))
    conn.execute(
        "INSERT INTO pending_2fa(token_digest, username, ip, user_agent, created, expires)"
        " VALUES (?,?,?,?,?,?)",
        (token_digest(token), username, ip, ua, now, expires))
    return token, expires


def peek_pending(conn, token: str) -> "dict | None":
    """Read a pending challenge WITHOUT consuming it — lets the user retry a
    mistyped code. The per-account failure lockout still bounds brute force."""
    from app.security import token_digest
    if not token:
        return None
    now = int(time.time())
    row = conn.execute(
        "SELECT * FROM pending_2fa WHERE token_digest = ? AND expires > ?",
        (token_digest(token), now)).fetchone()
    if row is None:
        # expired or unknown → clean up stale row if present
        conn.execute("DELETE FROM pending_2fa WHERE token_digest = ? AND expires <= ?",
                     (token_digest(token), now))
        return None
    return dict(row)


def consume_pending(conn, token: str) -> "dict | None":
    from app.security import token_digest
    if not token:
        return None
    row = conn.execute(
        "SELECT * FROM pending_2fa WHERE token_digest = ? AND expires > ?",
        (token_digest(token), int(time.time()))).fetchone()
    if row is None:
        return None
    conn.execute("DELETE FROM pending_2fa WHERE token_digest = ?",
                 (row["token_digest"],))
    return dict(row)
