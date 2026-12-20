"""Threat Archive — searchable knowledge base of major historical cyber
attacks, with case linking so investigators can correlate real-world
TTPs with their evidence."""
from __future__ import annotations

import json

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field

from app import audit as audit_mod
from app import rbac
from app.db import transaction
from app.security import utc_now

router = APIRouter(tags=["threats"])

_LIST_SQL = ("SELECT id, name, year, category, actor, vector, sector, mitre"
             " FROM threats")


@router.get("/threats")
def list_threats(q: str = Query(default="", max_length=120),
                 category: str = Query(default="", max_length=80),
                 ctx: rbac.Ctx = Depends(rbac.get_ctx),
                 user=Depends(rbac.current_user)):
    """Filterable archive: free-text search over name/actor/summary + category."""
    where, args = [], []
    if q:
        like = f"%{q}%"
        where.append("(name LIKE ? OR actor LIKE ? OR summary LIKE ? OR"
                     " category LIKE ? OR vector LIKE ? OR iocs LIKE ? OR mitre LIKE ?)")
        args += [like] * 7
    if category:
        where.append("category = ?")
        args.append(category)
    sql = _LIST_SQL + (" WHERE " + " AND ".join(where) if where else "") + " ORDER BY year"
    rows = [dict(r) for r in ctx.conn.execute(sql, tuple(args)).fetchall()]
    cats = [r["category"] for r in ctx.conn.execute(
        "SELECT DISTINCT category FROM threats ORDER BY category").fetchall()]
    return {"threats": rows, "total": len(rows), "categories": cats}


@router.get("/threats/{threat_id}")
def get_threat(threat_id: str, ctx: rbac.Ctx = Depends(rbac.get_ctx),
               user=Depends(rbac.current_user)):
    row = ctx.conn.execute("SELECT * FROM threats WHERE id = ?",
                           (threat_id,)).fetchone()
    if row is None:
        raise HTTPException(404, "Threat not found")
    linked = [r["case_id"] for r in ctx.conn.execute(
        "SELECT case_id FROM case_threats WHERE threat_id = ?",
        (threat_id,)).fetchall()]
    d = dict(row)
    d["linked_cases"] = linked
    return d


class LinkIn(BaseModel):
    threat_id: str = Field(min_length=1, max_length=64)
    note: str = Field(default="", max_length=500)


@router.post("/cases/{case_id}/threats")
def link_threat(case_id: str, payload: LinkIn, ctx: rbac.Ctx = Depends(rbac.get_ctx),
                user=Depends(rbac.require("INVESTIGATOR", "ADMIN"))):
    """Tag a case with a historical attack archetype (e.g. WannaCry-like TTPs)."""
    case = ctx.conn.execute("SELECT id FROM cases WHERE id = ?", (case_id,)).fetchone()
    if case is None:
        raise HTTPException(404, "Case not found")
    threat = ctx.conn.execute("SELECT id, name FROM threats WHERE id = ?",
                              (payload.threat_id,)).fetchone()
    if threat is None:
        raise HTTPException(404, "Threat not found")
    with transaction(ctx.conn):
        ctx.conn.execute(
            "INSERT OR REPLACE INTO case_threats(case_id, threat_id, linked_by, note,"
            " created) VALUES (?,?,?,?,?)",
            (case_id, payload.threat_id, user["name"], payload.note.strip(), utc_now()))
        audit_mod.append(ctx.conn, "THREAT_LINKED", user["name"], user["role"],
                         case_id,
                         f"Linked to historical attack archetype: {threat['name']}",
                         detail={"threat_id": payload.threat_id,
                                 "threat_name": threat["name"],
                                 "note": payload.note.strip()})
    return {"ok": True, "case_id": case_id, "threat_id": payload.threat_id}


@router.delete("/cases/{case_id}/threats/{threat_id}")
def unlink_threat(case_id: str, threat_id: str, ctx: rbac.Ctx = Depends(rbac.get_ctx),
                  user=Depends(rbac.require("INVESTIGATOR", "ADMIN"))):
    row = ctx.conn.execute(
        "SELECT 1 FROM case_threats WHERE case_id = ? AND threat_id = ?",
        (case_id, threat_id)).fetchone()
    if row is None:
        raise HTTPException(404, "Link not found")
    with transaction(ctx.conn):
        ctx.conn.execute("DELETE FROM case_threats WHERE case_id = ? AND threat_id = ?",
                         (case_id, threat_id))
        audit_mod.append(ctx.conn, "THREAT_UNLINKED", user["name"], user["role"],
                         case_id, f"Removed threat link {threat_id}",
                         detail={"threat_id": threat_id})
    return {"ok": True}
