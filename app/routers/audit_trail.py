"""Custody Audit Trail — hash-chained ledger browsing and integrity verification."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Query

from app import audit as audit_mod
from app import rbac
from app.security import utc_now

router = APIRouter(tags=["audit"])


@router.get("/audit")
def get_audit(action: str = Query(default="", max_length=64),
              actor: str = Query(default="", max_length=64),
              target: str = Query(default="", max_length=120),
              q: str = Query(default="", max_length=200),
              limit: int = Query(default=200, ge=1, le=2000),
              ctx: rbac.Ctx = Depends(rbac.get_ctx),
              user=Depends(rbac.current_user)):
    # Newest first from SQL, returned oldest->newest for a natural timeline.
    desc = audit_mod.read_events(ctx.conn, action=action, actor=actor,
                                 target=target, q=q, limit=limit)
    events = list(reversed(desc))
    chain = audit_mod.verify_chain(events)
    total = ctx.conn.execute(
        "SELECT count(*) AS n FROM audit" +
        ((" WHERE action = ?" if action else "")), (action,) if action else ()
    ).fetchone()["n"]
    return {
        "events": events,
        "returned": len(events),
        "total_matching": total,
        "chain_valid": chain["valid"],
        "chain_checked": chain["checked"],
        "actions": audit_mod.distinct_actions(ctx.conn),
        "forensic_note": ("Each event hashes the previous digest plus a canonical JSON "
                          "encoding of its fields — the ledger is append-only and "
                          "tamper-evident relative to a trusted checkpoint."),
    }


@router.post("/audit/verify")
def verify_audit_chain(ctx: rbac.Ctx = Depends(rbac.get_ctx),
                       user=Depends(rbac.current_user)):
    result = audit_mod.chain_status(ctx.conn)
    return {**result, "checked_at": utc_now()}
