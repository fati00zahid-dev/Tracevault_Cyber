"""Case Registry — create, search/filter, status transitions, Admin-only delete."""
from __future__ import annotations

import secrets

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field

from app import audit as audit_mod
from app import rbac
from app.db import transaction
from app.security import utc_now

router = APIRouter(tags=["cases"])

STATUSES = ("OPEN", "UNDER_INVESTIGATION", "CLOSED")


class CaseIn(BaseModel):
    title: str = Field(min_length=1, max_length=120)
    incident: str = Field(min_length=1, max_length=80)
    status: str = Field(default="OPEN", max_length=30)
    lead: str = Field(min_length=1, max_length=100)
    summary: str = Field(default="", max_length=2000)


class StatusIn(BaseModel):
    status: str = Field(max_length=30)


def _viewer_log(ctx, target: str, reason: str) -> None:
    """Reads by VIEWER accounts are recorded as server-owned VIEWED_RECORD events."""
    if ctx.user and ctx.user["role"] == "VIEWER":
        audit_mod.append(ctx.conn, "VIEWED_RECORD", ctx.user["name"], "VIEWER",
                         target, reason)


@router.get("/cases")
def list_cases(q: str = Query(default="", max_length=120),
               status: str = Query(default="", max_length=30),
               ctx: rbac.Ctx = Depends(rbac.get_ctx),
               user=Depends(rbac.current_user)):
    ctx.user = user
    sql = "SELECT * FROM cases"
    where, args = [], []
    if q:
        where.append("(id LIKE ? OR title LIKE ? OR incident LIKE ? OR lead LIKE ?"
                     " OR summary LIKE ?)")
        like = f"%{q}%"
        args += [like] * 5
    if status:
        if status not in STATUSES:
            raise HTTPException(400, "Invalid case status filter")
        where.append("status = ?")
        args.append(status)
    if where:
        sql += " WHERE " + " AND ".join(where)
    sql += " ORDER BY rowid DESC"
    rows = [dict(r) for r in ctx.conn.execute(sql, tuple(args)).fetchall()]
    _viewer_log(ctx, "CASES", "Viewed case register")
    return {"cases": rows, "total": len(rows)}


@router.get("/cases/{case_id}")
def get_case(case_id: str, ctx: rbac.Ctx = Depends(rbac.get_ctx),
             user=Depends(rbac.current_user)):
    ctx.user = user
    row = ctx.conn.execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()
    if row is None:
        raise HTTPException(404, "Case not found")
    evidence = [dict(r) for r in ctx.conn.execute(
        "SELECT id, name, kind, status, custodian, bytes, entropy, encrypted, ioc_flag,"
        " baseline, registered FROM evidence WHERE case_id = ? ORDER BY rowid DESC",
        (case_id,),
    ).fetchall()]
    _viewer_log(ctx, case_id, "Viewed case record")
    threats = [dict(r) for r in ctx.conn.execute(
        "SELECT t.id, t.name, t.year, t.category, t.mitre, ct.note, ct.linked_by"
        " FROM case_threats ct JOIN threats t ON t.id = ct.threat_id"
        " WHERE ct.case_id = ? ORDER BY t.year", (case_id,)).fetchall()]
    return {**dict(row), "evidence": evidence, "threats": threats}


@router.post("/cases", status_code=201)
def create_case(payload: CaseIn, ctx: rbac.Ctx = Depends(rbac.get_ctx),
                user=Depends(rbac.require("INVESTIGATOR", "ADMIN"))):
    status = (payload.status or "OPEN").upper()
    if status not in STATUSES:
        raise HTTPException(400, "Status must be OPEN, UNDER_INVESTIGATION or CLOSED")
    case_id = "CASE-" + secrets.token_hex(4).upper()
    with transaction(ctx.conn):
        ctx.conn.execute(
            "INSERT INTO cases(id, title, incident, status, lead, summary, created)"
            " VALUES (?,?,?,?,?,?,?)",
            (case_id, payload.title.strip(), payload.incident.strip(), status,
             payload.lead.strip(), payload.summary.strip(), utc_now()),
        )
        audit_mod.append(ctx.conn, "CREATED_CASE", user["name"], user["role"], case_id,
                         payload.title.strip(),
                         detail={"status": status, "incident": payload.incident.strip()})
    return {"id": case_id, "status": status}


@router.patch("/cases/{case_id}/status")
def set_status(case_id: str, payload: StatusIn, ctx: rbac.Ctx = Depends(rbac.get_ctx),
               user=Depends(rbac.require("INVESTIGATOR", "ADMIN"))):
    status = payload.status.upper().strip()
    if status not in STATUSES:
        raise HTTPException(400, "Status must be OPEN, UNDER_INVESTIGATION or CLOSED")
    with transaction(ctx.conn):
        row = ctx.conn.execute("SELECT status FROM cases WHERE id = ?", (case_id,)).fetchone()
        if row is None:
            raise HTTPException(404, "Case not found")
        old = row["status"]
        if old == status:
            return {"id": case_id, "status": old, "changed": False}
        ctx.conn.execute("UPDATE cases SET status = ? WHERE id = ?", (status, case_id))
        audit_mod.append(ctx.conn, "UPDATED_CASE_STATUS", user["name"], user["role"],
                         case_id, f"{old} -> {status}",
                         detail={"from": old, "to": status})
    return {"id": case_id, "status": status, "changed": True}


@router.delete("/cases/{case_id}")
def delete_case(case_id: str, ctx: rbac.Ctx = Depends(rbac.get_ctx),
                user=Depends(rbac.require("ADMIN")),
                _step_up=Depends(rbac.require_step_up)):
    """Transactional Admin-only delete: case + linked evidence in one commit.
    The audit ledger itself is append-only and keeps the full history.
    Zero-trust: requires a fresh step-up re-authentication (password + TOTP)."""
    with transaction(ctx.conn):
        row = ctx.conn.execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()
        if row is None:
            raise HTTPException(404, "Case not found")
        linked = ctx.conn.execute(
            "SELECT count(*) AS n FROM evidence WHERE case_id = ?", (case_id,)).fetchone()["n"]
        ctx.conn.execute("DELETE FROM evidence WHERE case_id = ?", (case_id,))
        ctx.conn.execute("DELETE FROM cases WHERE id = ?", (case_id,))
        audit_mod.append(ctx.conn, "DELETED_CASE", user["name"], user["role"], case_id,
                         f"Admin delete — removed case with {linked} linked evidence item(s)",
                         detail={"title": row["title"], "evidence_removed": linked,
                                 "audit_preserved": True})
    return {"ok": True, "evidence_removed": linked}
