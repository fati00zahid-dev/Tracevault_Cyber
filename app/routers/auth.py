"""Authentication: login (rate-limited, optional TOTP 2FA), logout, step-up.

Sessions survive page reloads through two channels:
  1. HttpOnly cookie `tv_session` (SameSite from env, Secure only on HTTPS)
  2. a short-lived bearer token returned in the login body and kept in
     web storage by the client — a compatibility fallback for sandboxed
     preview frames where cookies are unavailable.
Both channels resolve to the same server-side session row.

Hardened flow for accounts with 2FA (Admins):
  POST /login            → {requires_2fa, pending_token}   (password OK)
  POST /login/2fa        → full session                     (6-digit TOTP or backup code)
  POST /auth/step-up     → password (+ TOTP) re-auth for privileged actions
"""
from __future__ import annotations

import time

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field

from app import audit as audit_mod
from app import rbac, security, twofa
from app.config import cfg

router = APIRouter(tags=["auth"])

COOKIE_NAME = "tv_session"


class LoginIn(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class Login2faIn(BaseModel):
    pending_token: str = Field(min_length=8, max_length=256)
    code: str = Field(min_length=4, max_length=20)


class StepUpIn(BaseModel):
    password: str = Field(min_length=1, max_length=256)
    code: str = Field(default="", max_length=20)


def _set_session_cookie(response: Response, request: Request, token: str) -> None:
    response.set_cookie(
        key=COOKIE_NAME,
        value=token,
        max_age=cfg.session_ttl_hours * 3600,
        httponly=True,
        secure=cfg.cookie_secure(request),
        samesite=cfg.cookie_samesite.lower(),
        path="/",
    )


def _client_meta(request: Request) -> tuple[str, str]:
    ip = (request.client.host if request.client else "unknown") or "unknown"
    ua = (request.headers.get("user-agent", "") or "")[:300]
    return ip, ua


def _finish_login(ctx, request: Request, response: Response, row, ip: str, ua: str) -> dict:
    """Create the session, run device/anomaly checks, audit, set cookie."""
    # Device history: was this (ip, user-agent) seen before for this user?
    known = security.is_known_device(ctx.conn, row["name"], ip, ua)
    had_prior = security.had_prior_logins(ctx.conn, row["name"])
    new_device = (not known) and had_prior
    security.record_login_device(ctx.conn, row["name"], ip, ua, success=True)

    security.purge_expired_sessions(ctx.conn)
    token, expires = security.create_session(ctx.conn, row["name"], ip=ip, user_agent=ua)

    # Concurrent / suspicious sessions: other active sessions on different devices.
    others = security.other_active_devices(ctx.conn, row["name"],
                                           exclude_digest=security.token_digest(token))
    concurrent = len(others) >= 2

    detail = {"ip": ip, "user_agent": ua, "new_device": new_device,
              "other_devices": len(others)}
    audit_mod.append(ctx.conn, "SIGNED_IN", row["name"], row["role"], "SESSION",
                     "Authenticated laboratory session", detail=detail)
    if new_device:
        audit_mod.append(ctx.conn, "LOGIN_NEW_DEVICE", row["name"], row["role"],
                         "SESSION",
                         f"Sign-in from a new device/IP ({ip})",
                         detail={"ip": ip, "user_agent": ua})
    if concurrent:
        audit_mod.append(ctx.conn, "CONCURRENT_SESSION_ALERT", row["name"], row["role"],
                         "SESSION",
                         f"Concurrent sessions from {len(others)} other device(s) while signing in",
                         detail={"ip": ip, "devices": others})

    _set_session_cookie(response, request, token)
    return {
        "ok": True,
        "username": row["name"],
        "role": row["role"],
        "token": token,
        "expires": expires,
        "ttl_hours": cfg.session_ttl_hours,
        "new_device": new_device,
        "twofa": bool(row["totp_enabled"]) if "totp_enabled" in row.keys() else False,
    }


@router.post("/login")
def login(payload: LoginIn, request: Request, response: Response,
          ctx: rbac.Ctx = Depends(rbac.get_ctx)):
    username = payload.username.strip()
    password = payload.password
    if not username or not password:
        raise HTTPException(400, "Username and password are required")
    ip, ua = _client_meta(request)

    # 1) Brute-force lockout — checked before credentials are evaluated.
    state = security.login_state(ctx.conn, username)
    if state["locked"]:
        audit_mod.append(ctx.conn, "FAILED_LOGIN", username, "ANONYMOUS", "SESSION",
                         "Attempt blocked by account lockout",
                         detail={"ip": ip, "locked": True,
                                 "retry_after": state["retry_after"]})
        raise HTTPException(
            429,
            f"Too many failed sign-ins — account locked for {state['retry_after']}s. "
            "Event logged as FAILED_LOGIN.",
        )

    # 2) Credential check (Argon2id, constant-work even for unknown users).
    row = ctx.conn.execute("SELECT * FROM users WHERE name = ?", (username,)).fetchone()
    digest = row["digest"] if row else ""
    if not security.verify_password(digest, password):
        security.record_login_attempt(ctx.conn, username, ip, success=False)
        audit_mod.append(ctx.conn, "FAILED_LOGIN", username, "ANONYMOUS", "SESSION",
                         "Invalid username or password",
                         detail={"ip": ip, "locked": False})
        state = security.login_state(ctx.conn, username)
        if state["locked"]:
            audit_mod.append(ctx.conn, "LOGIN_LOCKOUT", username, "SYSTEM", "SESSION",
                             f"Lockout after {state['failures']} failed attempts",
                             detail={"ip": ip, "lockout_seconds": cfg.login_lockout_seconds})
        raise HTTPException(401, "Invalid username or password")

    # 3a) Password OK — account has 2FA: hold a short-lived pending challenge.
    if row["totp_enabled"]:
        security.record_login_attempt(ctx.conn, username, ip, success=True)
        pending, _expires = twofa.issue_pending(ctx.conn, username, ip, ua)
        audit_mod.append(ctx.conn, "TWOFA_CHALLENGE", row["name"], row["role"],
                         "SESSION", "Password accepted — awaiting TOTP code",
                         detail={"ip": ip})
        return {"ok": True, "requires_2fa": True, "pending_token": pending,
                "username": row["name"], "role": row["role"],
                "challenge_ttl_seconds": 300}

    # 3b) No 2FA — complete the sign-in.
    security.record_login_attempt(ctx.conn, username, ip, success=True)
    return _finish_login(ctx, request, response, row, ip, ua)


@router.post("/login/2fa")
def login_2fa(payload: Login2faIn, request: Request, response: Response,
              ctx: rbac.Ctx = Depends(rbac.get_ctx)):
    """Second factor: verify the pending challenge with a TOTP or backup code."""
    ip, ua = _client_meta(request)
    pending = twofa.peek_pending(ctx.conn, payload.pending_token)
    if pending is None:
        raise HTTPException(401, "2FA challenge expired or invalid — sign in again")

    username = pending["username"]
    lock = twofa.twofa_locked(ctx.conn, username)
    if lock["locked"]:
        audit_mod.append(ctx.conn, "TWOFA_LOCKOUT", username, "SYSTEM", "SESSION",
                         "2FA code entry locked after repeated failures",
                         detail={"ip": ip, "retry_after": lock["retry_after"]})
        raise HTTPException(429, f"Too many failed 2FA attempts — locked for "
                                 f"{lock['retry_after']}s")

    row = ctx.conn.execute("SELECT * FROM users WHERE name = ?", (username,)).fetchone()
    if row is None or not row["totp_enabled"]:
        raise HTTPException(401, "2FA is not enabled for this account")

    ok, how, updated_codes = twofa.try_login_code(
        row["recovery_codes"], row["totp_secret"], payload.code)
    if not ok:
        state = twofa.record_twofa_attempt(ctx.conn, username, success=False)
        audit_mod.append(ctx.conn, "TWOFA_FAILURE", username, row["role"], "SESSION",
                         "Invalid 2FA code",
                         detail={"ip": ip, "failures": state["failures"],
                                 "locked": state["locked"]})
        if state["locked"]:
            audit_mod.append(ctx.conn, "TWOFA_LOCKOUT", username, "SYSTEM", "SESSION",
                             f"2FA lockout after {state['failures']} failed attempts",
                             detail={"ip": ip})
        raise HTTPException(401, "Invalid 2FA code")

    twofa.record_twofa_attempt(ctx.conn, username, success=True)
    twofa.consume_pending(ctx.conn, payload.pending_token)   # single-use on success
    if how == "backup":
        ctx.conn.execute("UPDATE users SET recovery_codes = ? WHERE name = ?",
                         (updated_codes, username))
        audit_mod.append(ctx.conn, "TWOFA_BACKUP_USED", username, row["role"],
                         "SESSION", "Signed in with a one-time backup recovery code",
                         detail={"ip": ip})

    security.record_login_attempt(ctx.conn, username, ip, success=True)
    return _finish_login(ctx, request, response, row, ip, ua)


@router.post("/auth/step-up")
def step_up(payload: StepUpIn, request: Request, ctx: rbac.Ctx = Depends(rbac.get_ctx),
            user=Depends(rbac.current_user)):
    """Re-authenticate the current session for privileged Admin operations:
    password + current TOTP code (when 2FA is enabled). Grants a short-lived
    step-up window on this session."""
    ip, ua = _client_meta(request)
    if not security.verify_password(user["digest"], payload.password):
        audit_mod.append(ctx.conn, "STEP_UP_DENIED", user["name"], user["role"],
                         "SESSION", "Step-up failed — invalid password",
                         detail={"ip": ip})
        raise HTTPException(401, "Step-up failed — invalid password")

    if user["totp_enabled"]:
        lock = twofa.twofa_locked(ctx.conn, user["name"])
        if lock["locked"]:
            raise HTTPException(429, f"Too many failed 2FA attempts — locked for "
                                     f"{lock['retry_after']}s")
        ok, how, updated_codes = twofa.try_login_code(
            user["recovery_codes"], user["totp_secret"], payload.code or "")
        if not ok:
            state = twofa.record_twofa_attempt(ctx.conn, user["name"], success=False)
            audit_mod.append(ctx.conn, "TWOFA_FAILURE", user["name"], user["role"],
                             "SESSION", "Invalid 2FA code at step-up",
                             detail={"ip": ip, "failures": state["failures"]})
            raise HTTPException(401, "Step-up failed — invalid 2FA code")
        twofa.record_twofa_attempt(ctx.conn, user["name"], success=True)
        if how == "backup":
            ctx.conn.execute("UPDATE users SET recovery_codes = ? WHERE name = ?",
                             (updated_codes, user["name"]))

    until = security.grant_step_up(ctx.conn, ctx.token, seconds=cfg.step_up_ttl_seconds)
    audit_mod.append(ctx.conn, "STEP_UP_GRANTED", user["name"], user["role"], "SESSION",
                     "Privileged action re-authenticated",
                     detail={"ip": ip, "valid_until": until})
    return {"ok": True, "valid_for_seconds": cfg.step_up_ttl_seconds, "until": until,
            "twofa_used": bool(user["totp_enabled"])}


@router.get("/auth/2fa/status")
def two_fa_status(ctx: rbac.Ctx = Depends(rbac.get_ctx), user=Depends(rbac.current_user)):
    try:
        codes = json_loads_list(user["recovery_codes"])
    except Exception:
        codes = []
    remaining = sum(1 for c in codes if isinstance(c, dict) and not c.get("used"))
    return {
        "enabled": bool(user["totp_enabled"]),
        "has_pending_secret": bool(user["totp_secret"]) and not user["totp_enabled"],
        "recovery_remaining": remaining,
        "role": user["role"],
    }


def json_loads_list(value) -> list:
    import json as _json
    if isinstance(value, list):
        return value
    return _json.loads(value or "[]")


@router.post("/logout")
def logout(request: Request, response: Response, ctx: rbac.Ctx = Depends(rbac.get_ctx)):
    token = request.headers.get("Authorization", "")
    token = token[7:].strip() if token.lower().startswith("bearer ") else \
        request.cookies.get(COOKIE_NAME, "")
    row = security.resolve_session(ctx.conn, token) if token else None
    if row is not None:
        security.revoke_session(ctx.conn, token)
        audit_mod.append(ctx.conn, "SIGNED_OUT", row["name"], row["role"], "SESSION",
                         "Session revoked")
    response.delete_cookie(COOKIE_NAME, path="/")
    return {"ok": True}


@router.get("/me")
def me(ctx: rbac.Ctx = Depends(rbac.get_ctx), user=Depends(rbac.current_user)):
    import time as _time
    expires = int(_time.time()) + cfg.session_ttl_hours * 3600
    return {"username": user["name"], "role": user["role"],
            "ttl_hours": cfg.session_ttl_hours, "expires": expires,
            "twofa": bool(user["totp_enabled"]),
            "step_up": security.step_up_active(user)}
