"""Security Alerts feed — failed logins, RBAC denials, tampering, IOC hits."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Query

from app import audit as audit_mod
from app import rbac

router = APIRouter(tags=["alerts"])

SQL = """
SELECT * FROM audit
WHERE action IN ('FAILED_LOGIN','LOGIN_LOCKOUT','UNAUTHORIZED_ACTION_ATTEMPT','IOC_MATCH',
                 'TWOFA_FAILURE','TWOFA_LOCKOUT','LOGIN_NEW_DEVICE',
                 'CONCURRENT_SESSION_ALERT','STEP_UP_DENIED')
   OR (action='VERIFIED_INTEGRITY' AND detail LIKE '%"TAMPERED"%')
ORDER BY id DESC LIMIT ?
"""


def _severity(action: str, detail: str, reason: str) -> tuple[str, str]:
    return audit_mod.alert_info(action, detail)


@router.get("/alerts")
def alerts(limit: int = Query(default=100, ge=1, le=500),
           ctx: rbac.Ctx = Depends(rbac.get_ctx),
           user=Depends(rbac.current_user)):
    rows = ctx.conn.execute(SQL, (limit,)).fetchall()
    items = []
    counts: dict[str, int] = {}
    for r in rows:
        severity, label = _severity(r["action"], r["detail"], r["reason"])
        counts[r["action"]] = counts.get(r["action"], 0) + 1
        items.append({
            "id": r["id"], "ts": r["ts"], "action": r["action"], "actor": r["actor"],
            "role": r["role"], "target": r["target"], "reason": r["reason"],
            "detail": r["detail"], "severity": severity, "label": label,
        })
    total = ctx.conn.execute(
        "SELECT count(*) AS n FROM audit WHERE action IN "
        "('FAILED_LOGIN','LOGIN_LOCKOUT','UNAUTHORIZED_ACTION_ATTEMPT','IOC_MATCH',"
        " 'TWOFA_FAILURE','TWOFA_LOCKOUT','LOGIN_NEW_DEVICE',"
        " 'CONCURRENT_SESSION_ALERT','STEP_UP_DENIED') "
        "OR (action='VERIFIED_INTEGRITY' AND detail LIKE ?)",
        ('%"TAMPERED"%',),
    ).fetchone()["n"]
    return {"alerts": items, "counts": counts, "total": total,
            "note": ("Derived from the append-only audit ledger: failed logins, "
                     "lockouts, RBAC denials, 2FA failures, new-device logins, "
                     "concurrent sessions, IOC matches and tampered evidence.")}
