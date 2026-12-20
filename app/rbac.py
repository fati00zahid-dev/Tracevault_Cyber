"""Server-side Role-Based Access Control.

Every protected endpoint declares the roles it accepts. A denied request is
answered with 403 Forbidden and an UNAUTHORIZED_ACTION_ATTEMPT event is
appended to the hash-chained audit trail (committed independently of the
rejected request so the evidence always persists).
"""
from __future__ import annotations

from dataclasses import dataclass, field

import sqlite3
from fastapi import Depends, HTTPException, Request

from app import audit as audit_mod
from app import db as db_mod

ROLES = ("ADMIN", "INVESTIGATOR", "VIEWER")


@dataclass
class Ctx:
    request: Request
    conn: sqlite3.Connection
    user: sqlite3.Row | None = None
    token: str = ""
    extras: dict = field(default_factory=dict)


def get_ctx(request: Request) -> Ctx:
    """One connection + request context per API call (closed after the response)."""
    conn = db_mod.connect()
    ctx = Ctx(request=request, conn=conn)
    try:
        yield ctx
    finally:
        conn.close()


def _extract_token(request: Request) -> str:
    auth = request.headers.get("Authorization", "")
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    return request.cookies.get("tv_session", "")


def current_user(ctx: Ctx = Depends(get_ctx)) -> sqlite3.Row:
    token = _extract_token(ctx.request)
    row = None
    if token:
        from app import security
        row = security.resolve_session(ctx.conn, token)
    if row is None:
        raise HTTPException(401, "Session expired or invalid — sign in again")
    ctx.user = row
    ctx.token = token
    return row


def require(*roles: str):
    """Dependency factory: allow only the listed roles; deny + audit otherwise."""
    roles = tuple(r.upper() for r in roles)

    def dependency(ctx: Ctx = Depends(get_ctx), user=Depends(current_user)):
        if user["role"] not in roles:
            req = ctx.request
            audit_mod.append(
                ctx.conn,
                "UNAUTHORIZED_ACTION_ATTEMPT",
                user["name"],
                user["role"],
                f"{req.method} {req.url.path}",
                f"Denied by RBAC — requires {'/'.join(roles)}",
                detail={"method": req.method, "path": req.url.path,
                        "required_roles": list(roles), "decision": "DENIED",
                        "status": 403},
            )
            raise HTTPException(
                403,
                f"403 Forbidden — role {user['role']} cannot perform this action "
                f"(requires {'/'.join(roles)}). Event logged as UNAUTHORIZED_ACTION_ATTEMPT.",
            )
        return user

    return dependency


def require_step_up(ctx: Ctx = Depends(get_ctx), user=Depends(current_user)):
    """Zero-trust gate for destructive/privileged Admin operations.

    The session must have re-authenticated recently (password + TOTP when the
    account has 2FA) via POST /api/auth/step-up. Denied attempts are audited.
    """
    if not step_up_active(ctx.conn, ctx, user):
        audit_mod.append(
            ctx.conn,
            "STEP_UP_DENIED",
            user["name"],
            user["role"],
            f"{ctx.request.method} {ctx.request.url.path}",
            "Privileged action blocked — step-up re-authentication required",
            detail={"method": ctx.request.method, "path": ctx.request.url.path,
                    "status": 403},
        )
        raise HTTPException(
            403,
            "STEP-UP REQUIRED: re-authenticate with your password"
            " (+ TOTP code when 2FA is enabled) before this privileged action.",
        )
    return user


def step_up_active(conn, ctx: Ctx, user) -> bool:
    from app import security
    if user["role"] != "ADMIN":
        return True  # step-up is an Admin protection; other roles already gated by RBAC
    row = conn.execute(
        "SELECT step_up_until FROM sessions WHERE token_digest = ?",
        (security.token_digest(ctx.token),)).fetchone()
    if row is None:
        return False
    import time
    return int(row["step_up_until"] or 0) > int(time.time())
