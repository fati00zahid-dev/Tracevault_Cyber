"""TraceVault configuration.

Every runtime setting and secret is loaded from the environment (.env).
Missing secrets are generated once and appended to .env so they persist
across restarts (session secret, report signing key, AES evidence key).
"""
from __future__ import annotations

import base64
import os
import secrets
from pathlib import Path

from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parent.parent
ENV_FILE = ROOT / ".env"
EXAMPLE_FILE = ROOT / ".env.example"
PUBLIC_DIR = ROOT / "public"
DATA_DIR = ROOT / "data"


def _bootstrap_env() -> None:
    if not ENV_FILE.exists() and EXAMPLE_FILE.exists():
        ENV_FILE.write_text(EXAMPLE_FILE.read_text(encoding="utf-8"), encoding="utf-8")
    load_dotenv(ENV_FILE, override=False)


def _ensure_secret(name: str, generator) -> str:
    value = os.environ.get(name, "").strip().strip('"').strip("'")
    if value:
        return value
    value = generator()
    try:
        with ENV_FILE.open("a", encoding="utf-8") as fh:
            fh.write(f"\n# auto-generated on first run — keep this value stable\n{name}={value}\n")
    except OSError:
        pass  # read-only FS: value still lives for this process
    os.environ[name] = value
    return value


def _int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, "") or default)
    except ValueError:
        return default


def _str(name: str, default: str) -> str:
    return (os.environ.get(name, "") or default).strip() or default


_bootstrap_env()


def _b64url_decode(value: str) -> bytes:
    pad = "=" * (-len(value) % 4)
    return base64.urlsafe_b64decode(value + pad)


class Settings:
    """Immutable application settings resolved from the environment."""

    def __init__(self) -> None:
        self.host: str = _str("TRACEVAULT_HOST", "0.0.0.0")
        self.port: int = _int("TRACEVAULT_PORT", 8081)

        db_raw = _str("TRACEVAULT_DB", "data/tracevault.db")
        db_path = Path(db_raw)
        self.db_path: Path = db_path if db_path.is_absolute() else (ROOT / db_path)

        self.session_secret: bytes = bytes.fromhex(
            _ensure_secret("SESSION_SECRET", lambda: secrets.token_hex(32))
        )
        self.report_signing_key: bytes = bytes.fromhex(
            _ensure_secret("REPORT_SIGNING_KEY", lambda: secrets.token_hex(32))
        )
        aes_raw = _ensure_secret(
            "EVIDENCE_AES_KEY",
            lambda: base64.urlsafe_b64encode(secrets.token_bytes(32)).decode().rstrip("="),
        )
        self.evidence_aes_key: bytes = _b64url_decode(aes_raw)
        if len(self.evidence_aes_key) != 32:  # repair a malformed key
            self.evidence_aes_key = secrets.token_bytes(32)

        self.session_ttl_hours: int = max(1, _int("SESSION_TTL_HOURS", 8))
        self.cookie_secure_mode: str = _str("COOKIE_SECURE", "auto").lower()  # auto|true|false
        self.cookie_samesite: str = _str("COOKIE_SAMESITE", "Lax").capitalize()
        if self.cookie_samesite not in ("Lax", "Strict", "None"):
            self.cookie_samesite = "Lax"

        self.login_max_attempts: int = max(1, _int("LOGIN_MAX_ATTEMPTS", 5))
        self.login_window_seconds: int = max(60, _int("LOGIN_WINDOW_SECONDS", 900))
        self.login_lockout_seconds: int = max(60, _int("LOGIN_LOCKOUT_SECONDS", 900))

        # Zero-trust admin protection
        self.step_up_ttl_seconds: int = max(60, _int("STEP_UP_TTL_SECONDS", 300))

        self.max_evidence_bytes: int = max(1024, _int("MAX_EVIDENCE_BYTES", 10 * 1024 * 1024))
        self.demo_seed: bool = _str("TRACEVAULT_DEMO", "1") == "1"

    # ------------------------------------------------------------------ cookie
    def cookie_secure(self, request) -> bool:
        """Secure flag only when the request is actually HTTPS (directly or via proxy)."""
        if self.cookie_secure_mode == "true":
            return True
        if self.cookie_secure_mode == "false":
            return False
        forwarded = request.headers.get("x-forwarded-proto", "")
        scheme = forwarded.split(",")[0].strip().lower() if forwarded else request.url.scheme
        return scheme == "https"


cfg = Settings()
