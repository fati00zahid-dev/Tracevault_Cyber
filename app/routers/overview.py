"""Command Overview — live dashboard statistics."""
from __future__ import annotations

from fastapi import APIRouter, Depends

from app import audit as audit_mod
from app import rbac

router = APIRouter(tags=["overview"])

STATS_SQL = """
SELECT
  (SELECT count(*) FROM cases)                                        AS cases_total,
  (SELECT count(*) FROM cases WHERE status='OPEN')                    AS cases_open,
  (SELECT count(*) FROM cases WHERE status='UNDER_INVESTIGATION')     AS cases_investigating,
  (SELECT count(*) FROM cases WHERE status='CLOSED')                   AS cases_closed,
  (SELECT count(*) FROM evidence)                                     AS evidence_total,
  (SELECT count(*) FROM evidence WHERE status='INTACT')               AS intact,
  (SELECT count(*) FROM evidence WHERE status='TAMPERED')             AS tampered,
  (SELECT count(*) FROM evidence WHERE status='UNVERIFIED')           AS unverified,
  (SELECT count(*) FROM evidence WHERE ioc_flag=1)                    AS ioc_flagged,
  (SELECT count(*) FROM evidence WHERE encrypted=1)                   AS encrypted_count,
  (SELECT count(*) FROM audit WHERE action='TRANSFERRED_CUSTODY')     AS transfers,
  (SELECT count(*) FROM audit)                                        AS audit_events
"""

SECURITY_COUNT_SQL = """
SELECT count(*) AS n FROM audit
WHERE action IN ('FAILED_LOGIN','LOGIN_LOCKOUT','UNAUTHORIZED_ACTION_ATTEMPT','IOC_MATCH')
   OR (action='VERIFIED_INTEGRITY' AND detail LIKE '%"TAMPERED"%')
"""


def security_alerts(conn, limit: int = 6) -> list[dict]:
    rows = conn.execute(
        "SELECT * FROM audit WHERE action IN "
        "('FAILED_LOGIN','LOGIN_LOCKOUT','UNAUTHORIZED_ACTION_ATTEMPT','IOC_MATCH') "
        "OR (action='VERIFIED_INTEGRITY' AND detail LIKE ?) "
        "ORDER BY id DESC LIMIT ?",
        ('%"TAMPERED"%', limit),
    ).fetchall()
    out = []
    for r in rows:
        severity, label = audit_mod.alert_info(r["action"], r["detail"])
        out.append({**dict(r), "severity": severity, "label": label})
    return out


@router.get("/overview")
def overview(ctx: rbac.Ctx = Depends(rbac.get_ctx), user=Depends(rbac.current_user)):
    stats = dict(ctx.conn.execute(STATS_SQL).fetchone())
    stats["security_alerts"] = ctx.conn.execute(SECURITY_COUNT_SQL).fetchone()["n"]
    chain = audit_mod.chain_status(ctx.conn)
    recent = [dict(r) for r in ctx.conn.execute(
        "SELECT * FROM audit WHERE action != 'VIEWED_RECORD' ORDER BY id DESC LIMIT 8"
    ).fetchall()]
    cases = [dict(r) for r in ctx.conn.execute(
        "SELECT * FROM cases ORDER BY rowid DESC LIMIT 4").fetchall()]
    return {
        "stats": stats,
        "chain_valid": chain["valid"],
        "chain_checked": chain["checked"],
        "recent": recent,
        "recent_cases": cases,
        "alerts": security_alerts(ctx.conn, 6),
        "live_at": audit_mod.utc_now(),
        "viewer": user["role"],
    }
