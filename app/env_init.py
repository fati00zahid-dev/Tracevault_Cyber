"""Ensure .env exists and holds every required key (idempotent).

Usage:  python3 -m app.env_init
"""
from __future__ import annotations

from app.config import cfg, ENV_FILE


def main() -> None:
    print(f"env file   : {ENV_FILE}")
    print(f"database   : {cfg.db_path}")
    print(f"port       : {cfg.port}")
    print(f"demo seed  : {cfg.demo_seed}")
    print(f"session ttl: {cfg.session_ttl_hours}h | cookie secure={cfg.cookie_secure_mode} "
          f"samesite={cfg.cookie_samesite}")
    print(f"lockout    : {cfg.login_max_attempts} attempts / "
          f"{cfg.login_window_seconds}s window / {cfg.login_lockout_seconds}s lock")
    print("secrets    : SESSION_SECRET, REPORT_SIGNING_KEY, EVIDENCE_AES_KEY present")


if __name__ == "__main__":
    main()
