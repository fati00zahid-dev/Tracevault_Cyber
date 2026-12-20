"""User directory — ADMIN only (list / create / update, with session revocation)."""
from __future__ import annotations

import re

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from app import audit as audit_mod
from app import rbac, security
from app.db import transaction

router = APIRouter(tags=["users"])

USERNAME_RE = re.compile(r"^[A-Za-z0-9._-]{3,64}$")


class UserIn(BaseModel):
    username: str = Field(min_length=3, max_length=64)
    password: str = Field(default="", max_length=256)
    role: str = Field(max_length=20)


@router.get("/users")
def list_users(ctx: rbac.Ctx = Depends(rbac.get_ctx),
               user=Depends(rbac.require("ADMIN"))):
    rows = ctx.conn.execute(
        "SELECT name, role, created FROM users ORDER BY name").fetchall()
    return [dict(r) for r in rows]


@router.post("/users")
def upsert_user(payload: UserIn, ctx: rbac.Ctx = Depends(rbac.get_ctx),
                user=Depends(rbac.require("ADMIN")),
                _step_up=Depends(rbac.require_step_up)):
    name = payload.username.strip()
    role = payload.role.upper().strip()
    password = payload.password

    if not USERNAME_RE.match(name):
        raise HTTPException(400, "Username must be 3-64 chars: letters, digits, . _ -")
    if role not in ("ADMIN", "INVESTIGATOR", "VIEWER"):
        raise HTTPException(400, "Role must be ADMIN, INVESTIGATOR or VIEWER")
    if name == user["name"]:
        raise HTTPException(400, "You cannot modify your own account here")

    existing = ctx.conn.execute("SELECT name FROM users WHERE name = ?", (name,)).fetchone()
    if existing is None:
        if len(password) < 12:
            raise HTTPException(400, "Password must be at least 12 characters")
        with transaction(ctx.conn):
            ctx.conn.execute(
                "INSERT INTO users(name, role, digest, created) VALUES (?,?,?,?)",
                (name, role, security.hash_password(password), security.utc_now()))
            audit_mod.append(ctx.conn, "MANAGED_USER", user["name"], user["role"], name,
                             f"Created account with role {role}",
                             detail={"role": role, "created": True})
        return {"ok": True, "created": True}

    # Update existing account: role and optional password; revoke its sessions.
    with transaction(ctx.conn):
        if password:
            if len(password) < 12:
                raise HTTPException(400, "Password must be at least 12 characters")
            ctx.conn.execute(
                "UPDATE users SET role = ?, digest = ? WHERE name = ?",
                (role, security.hash_password(password), name))
        else:
            ctx.conn.execute("UPDATE users SET role = ? WHERE name = ?", (role, name))
        revoked = security.revoke_user_sessions(ctx.conn, name)
        audit_mod.append(ctx.conn, "MANAGED_USER", user["name"], user["role"], name,
                         f"Updated account — role {role}" +
                         (", password rotated" if password else "") +
                         f", {revoked} session(s) revoked",
                         detail={"role": role, "password_rotated": bool(password),
                                 "sessions_revoked": revoked})
    return {"ok": True, "created": False, "sessions_revoked": revoked}
