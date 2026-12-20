"""Hardened Admin security: TOTP 2FA enrolment + Active Session management.

- 2FA setup: generate a secret + QR (Google Authenticator / Authy compatible),
  confirm with a live code, receive one-time backup recovery codes.
- Sessions panel: every active session with login time, IP, user-agent and
  expiry — plus one-click Force Logout (step-up protected).
"""
from __future__ import annotations

import json

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from app import audit as audit_mod
from app import rbac, security, twofa
from app.db import transaction

router = APIRouter(tags=["security-admin"])


class EnableIn(BaseModel):
    code: str = Field(min_length=4, max_length=16)


class DisableIn(BaseModel):
    password: str = Field(min_length=1, max_length=256)
    code: str = Field(default="", max_length=16)


@router.get("/admin/2fa/setup")
def two_fa_setup(ctx: rbac.Ctx = Depends(rbac.get_ctx),
                 user=Depends(rbac.require("ADMIN"))):
    """Generate (or reuse) a pending TOTP secret + QR for this admin."""
    secret = user["totp_secret"] or twofa.generate_secret()
    if not user["totp_secret"]:
        with transaction(ctx.conn):
            ctx.conn.execute("UPDATE users SET totp_secret = ? WHERE name = ?",
                             (secret, user["name"]))
            audit_mod.append(ctx.conn, "TWOFA_SETUP", user["name"], user["role"],
                             "ACCOUNT", "TOTP secret generated (not yet enabled)",
                             detail={})
    return {
        "secret": secret,
        "qr": twofa.qr_data_uri(secret, user["name"]),
        "otpauth": twofa.otpauth_uri(secret, user["name"]),
        "enabled": bool(user["totp_enabled"]),
        "instructions": ("Scan the QR with Google Authenticator or Authy, then confirm "
                         "with the current 6-digit code to enable 2FA."),
    }


@router.post("/admin/2fa/enable")
def two_fa_enable(payload: EnableIn, ctx: rbac.Ctx = Depends(rbac.get_ctx),
                  user=Depends(rbac.require("ADMIN"))):
    """Confirm the first code, switch 2FA on, issue backup recovery codes."""
    secret = user["totp_secret"]
    if not secret:
        raise HTTPException(400, "Request a setup secret first (GET /api/admin/2fa/setup)")
    if user["totp_enabled"]:
        raise HTTPException(400, "2FA is already enabled")
    if not twofa.verify_totp(secret, payload.code):
        audit_mod.append(ctx.conn, "TWOFA_FAILURE", user["name"], user["role"],
                         "ACCOUNT", "Invalid code at 2FA enable",
                         detail={"stage": "enable"})
        raise HTTPException(401, "Invalid 2FA code — check your authenticator app")

    codes = twofa.issue_backup_codes()
    stored = json.dumps([{"hash": twofa.hash_code(c), "used": False} for c in codes])
    with transaction(ctx.conn):
        ctx.conn.execute(
            "UPDATE users SET totp_enabled = 1, recovery_codes = ? WHERE name = ?",
            (stored, user["name"]))
        audit_mod.append(ctx.conn, "TWOFA_ENABLED", user["name"], user["role"],
                         "ACCOUNT", "Two-factor authentication enabled (TOTP)",
                         detail={"method": "TOTP", "backup_codes": len(codes)})
    return {"ok": True, "enabled": True, "backup_codes": codes,
            "note": "Store these recovery codes somewhere safe — each works once."}


@router.post("/admin/2fa/disable")
def two_fa_disable(payload: DisableIn, ctx: rbac.Ctx = Depends(rbac.get_ctx),
                   user=Depends(rbac.require("ADMIN"))):
    if not user["totp_enabled"]:
        raise HTTPException(400, "2FA is not enabled")
    if not security.verify_password(user["digest"], payload.password):
        raise HTTPException(401, "Invalid password")
    if not twofa.try_login_code(user["recovery_codes"], user["totp_secret"],
                                payload.code)[0]:
        raise HTTPException(401, "Invalid 2FA code")
    with transaction(ctx.conn):
        ctx.conn.execute(
            "UPDATE users SET totp_enabled = 0, totp_secret = '', recovery_codes = '[]'"
            " WHERE name = ?", (user["name"],))
        audit_mod.append(ctx.conn, "TWOFA_DISABLED", user["name"], user["role"],
                         "ACCOUNT", "Two-factor authentication disabled",
                         detail={})
    return {"ok": True, "enabled": False}


@router.get("/admin/sessions")
def list_sessions(ctx: rbac.Ctx = Depends(rbac.get_ctx),
                  user=Depends(rbac.require("ADMIN"))):
    """Active sessions panel: who is signed in, from where, since when."""
    rows = security.list_active_sessions(ctx.conn)
    current_digest = security.token_digest(ctx.token)
    items = []
    for r in rows:
        items.append({
            "digest": r["digest"],
            "username": r["name"],
            "role": r["role"],
            "created": r["created"],
            "expires": r["expires"],
            "ip": r["ip"] or "—",
            "user_agent": r["user_agent"] or "—",
            "current": r["digest"] == current_digest,
            "step_up_active": int(r.get("step_up_until") or 0) > __import__("time").time(),
        })
    return {"sessions": items, "total": len(items),
            "note": "Force Logout revokes a session immediately (step-up required)."}


class RevokeIn(BaseModel):
    digest: str = Field(min_length=8, max_length=128)


@router.post("/admin/sessions/revoke")
def revoke_session(payload: RevokeIn, request: Request,
                   ctx: rbac.Ctx = Depends(rbac.get_ctx),
                   user=Depends(rbac.require("ADMIN")),
                   _step_up=Depends(rbac.require_step_up)):
    """One-click Force Logout for any active session (step-up protected)."""
    row = ctx.conn.execute(
        "SELECT s.*, u.role FROM sessions s JOIN users u ON u.name = s.name"
        " WHERE s.token_digest = ?", (payload.digest,)).fetchone()
    if row is None:
        raise HTTPException(404, "Session not found or already revoked")
    with transaction(ctx.conn):
        security.revoke_session_by_digest(ctx.conn, payload.digest)
        audit_mod.append(ctx.conn, "SESSION_FORCE_LOGOUT", user["name"], user["role"],
                         row["name"],
                         f"Admin force-logout of {row['name']}'s session"
                         + (" (own session)" if row["token_digest"] ==
                            security.token_digest(ctx.token) else ""),
                         detail={"ip": row["ip"], "user_agent": row["user_agent"],
                                "target_session": payload.digest[:16] + "…"})
    return {"ok": True, "revoked": row["name"]}
