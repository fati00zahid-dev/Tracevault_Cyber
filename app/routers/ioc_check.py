"""IOC Watchlist — ad-hoc scanning plus full runtime CRUD, import/export
(CSV/JSON) and 'Re-scan All Evidence' for Admins/Investigators."""
from __future__ import annotations

import csv
import io
import json

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import Response
from pydantic import BaseModel, Field

from app import audit as audit_mod
from app import ioc as ioc_mod
from app import rbac
from app.db import transaction
from app.security import utc_now

router = APIRouter(tags=["ioc"])

IOC_TYPES = ("hash", "ip", "domain", "keyword", "extension", "lolbin", "tool")
SEVERITIES = ("low", "medium", "high", "critical")


class CheckIn(BaseModel):
    text: str = Field(default="", max_length=200_000)


@router.post("/ioc/check")
def check_iocs(payload: CheckIn, ctx: rbac.Ctx = Depends(rbac.get_ctx),
               user=Depends(rbac.current_user)):
    """Ad-hoc scan of pasted text (hashes · IPs · domains · keywords/tools)."""
    result = ioc_mod.check_text(payload.text)
    data = ioc_mod.load_watchlist()
    result["watchlist_total"] = len(data.get("entries", []))
    result["checked_at"] = utc_now()
    return result


@router.get("/ioc/watchlist")
def watchlist(type: str = Query(default=""), severity: str = Query(default=""),
              status: str = Query(default=""), source: str = Query(default=""),
              ctx: rbac.Ctx = Depends(rbac.get_ctx),
              user=Depends(rbac.current_user)):
    """Watchlist with runtime filters: type · severity · enabled/disabled · source."""
    data = ioc_mod.load_watchlist(include_disabled=True)
    entries = data.get("entries", [])
    if type:
        entries = [e for e in entries if e.get("type") == type]
    if severity:
        entries = [e for e in entries if e.get("severity") == severity]
    if status == "enabled":
        entries = [e for e in entries if e.get("enabled", True)]
    elif status == "disabled":
        entries = [e for e in entries if not e.get("enabled", True)]
    if source:
        like = source.lower()
        entries = [e for e in entries if like in str(e.get("source", "")).lower()]

    all_entries = data.get("entries", [])
    counts: dict[str, int] = {}
    sev_counts: dict[str, int] = {}
    for e in all_entries:
        counts[e.get("type", "?")] = counts.get(e.get("type", "?"), 0) + 1
        sev_counts[e.get("severity", "?")] = sev_counts.get(e.get("severity", "?"), 0) + 1
    return {"updated": data.get("updated", ""), "note": data.get("note", ""),
            "counts": counts, "severity_counts": sev_counts,
            "entries": entries, "total": len(entries),
            "total_all": len(all_entries),
            "disabled_total": sum(1 for e in all_entries
                                  if not e.get("enabled", True))}


class IocIn(BaseModel):
    type: str = Field(max_length=20)
    value: str = Field(min_length=1, max_length=300)
    label: str = Field(default="", max_length=300)
    severity: str = Field(default="medium", max_length=20)
    source: str = Field(default="analyst", max_length=120)
    note: str = Field(default="", max_length=500)
    mitre: str = Field(default="", max_length=60)
    enabled: bool = True


class IocPatch(BaseModel):
    label: str | None = Field(default=None, max_length=300)
    severity: str | None = Field(default=None, max_length=20)
    note: str | None = Field(default=None, max_length=500)
    mitre: str | None = Field(default=None, max_length=60)
    enabled: bool | None = None


def _validate(ioc_type: str, severity: str) -> None:
    if ioc_type not in IOC_TYPES:
        raise HTTPException(400, f"type must be one of {', '.join(IOC_TYPES)}")
    if severity not in SEVERITIES:
        raise HTTPException(400, f"severity must be one of {', '.join(SEVERITIES)}")


@router.post("/ioc", status_code=201)
def create_ioc(payload: IocIn, ctx: rbac.Ctx = Depends(rbac.get_ctx),
               user=Depends(rbac.require("INVESTIGATOR", "ADMIN"))):
    _validate(payload.type.strip(), payload.severity)
    value = payload.value.strip()
    if payload.type == "hash" and len(value) != 64:
        raise HTTPException(400, "Hash indicators must be 64 hex characters")
    with transaction(ctx.conn):
        try:
            cur = ctx.conn.execute(
                "INSERT INTO iocs(ioc_type, value, label, severity, source, note,"
                " mitre, enabled, builtin, created) VALUES (?,?,?,?,?,?,?,?,0,?)",
                (payload.type, value, payload.label.strip(), payload.severity,
                 payload.source.strip() or "analyst", payload.note.strip(),
                 payload.mitre.strip(), 1 if payload.enabled else 0, utc_now()))
        except Exception:
            raise HTTPException(409, "That indicator already exists")
        audit_mod.append(ctx.conn, "IOC_CREATED", user["name"], user["role"],
                         value[:80],
                         f"Added {payload.type} indicator "
                         f"(severity {payload.severity})",
                         detail={"type": payload.type, "value": value,
                                "severity": payload.severity,
                                "mitre": payload.mitre, "id": cur.lastrowid})
    ioc_mod._invalidate()
    return {"ok": True, "id": cur.lastrowid}


@router.patch("/ioc/{ioc_id}")
def update_ioc(ioc_id: int, payload: IocPatch, ctx: rbac.Ctx = Depends(rbac.get_ctx),
               user=Depends(rbac.require("INVESTIGATOR", "ADMIN"))):
    row = ctx.conn.execute("SELECT * FROM iocs WHERE id = ?", (ioc_id,)).fetchone()
    if row is None:
        raise HTTPException(404, "Indicator not found")
    fields, args, changed = [], [], {}
    if payload.severity is not None:
        if payload.severity not in SEVERITIES:
            raise HTTPException(400, "Invalid severity")
        fields.append("severity = ?"); args.append(payload.severity)
        changed["severity"] = payload.severity
    if payload.label is not None:
        fields.append("label = ?"); args.append(payload.label.strip())
        changed["label"] = payload.label.strip()
    if payload.note is not None:
        fields.append("note = ?"); args.append(payload.note.strip())
        changed["note"] = payload.note.strip()
    if payload.mitre is not None:
        fields.append("mitre = ?"); args.append(payload.mitre.strip())
        changed["mitre"] = payload.mitre.strip()
    if payload.enabled is not None:
        fields.append("enabled = ?"); args.append(1 if payload.enabled else 0)
        changed["enabled"] = payload.enabled
    if not fields:
        raise HTTPException(400, "Nothing to update")
    with transaction(ctx.conn):
        ctx.conn.execute(f"UPDATE iocs SET {', '.join(fields)} WHERE id = ?",
                         (*args, ioc_id))
        audit_mod.append(ctx.conn, "IOC_UPDATED", user["name"], user["role"],
                         str(row["value"])[:80],
                         "Indicator updated: " + ", ".join(changed),
                         detail={"id": ioc_id, "changes": changed})
    ioc_mod._invalidate()
    return {"ok": True, "id": ioc_id, "changes": changed}


@router.delete("/ioc/{ioc_id}")
def delete_ioc(ioc_id: int, ctx: rbac.Ctx = Depends(rbac.get_ctx),
               user=Depends(rbac.require("INVESTIGATOR", "ADMIN"))):
    row = ctx.conn.execute("SELECT * FROM iocs WHERE id = ?", (ioc_id,)).fetchone()
    if row is None:
        raise HTTPException(404, "Indicator not found")
    with transaction(ctx.conn):
        ctx.conn.execute("DELETE FROM iocs WHERE id = ?", (ioc_id,))
        audit_mod.append(ctx.conn, "IOC_DELETED", user["name"], user["role"],
                         str(row["value"])[:80],
                         f"Removed {row['ioc_type']} indicator"
                         + (" (built-in)" if row["builtin"] else ""),
                         detail={"id": ioc_id, "type": row["ioc_type"],
                                "builtin": bool(row["builtin"])})
    ioc_mod._invalidate()
    return {"ok": True, "id": ioc_id}


class ImportIn(BaseModel):
    format: str = Field(default="json", max_length=10)
    data: str = Field(min_length=1, max_length=2_000_000)


@router.post("/ioc/import")
def import_iocs(payload: ImportIn, ctx: rbac.Ctx = Depends(rbac.get_ctx),
                user=Depends(rbac.require("INVESTIGATOR", "ADMIN"))):
    """Bulk import via JSON ([{type,value,...}] or {entries:[...]}) or CSV
    (header: type,value,label,severity,source,note,mitre,enabled)."""
    fmt = payload.format.lower()
    rows: list[dict] = []
    if fmt == "json":
        try:
            parsed = json.loads(payload.data)
        except ValueError as e:
            raise HTTPException(400, f"Invalid JSON: {e}")
        if isinstance(parsed, dict):
            parsed = parsed.get("entries", [])
        if not isinstance(parsed, list):
            raise HTTPException(400, "JSON must be a list of indicator objects")
        rows = parsed
    elif fmt == "csv":
        try:
            reader = csv.DictReader(io.StringIO(payload.data))
            rows = list(reader)
        except Exception as e:
            raise HTTPException(400, f"Invalid CSV: {e}")
    else:
        raise HTTPException(400, "format must be 'json' or 'csv'")

    imported = skipped = errors = 0
    with transaction(ctx.conn):
        for r in rows:
            if not isinstance(r, dict):
                errors += 1
                continue
            ioc_type = str(r.get("type", "")).strip()
            value = str(r.get("value", "")).strip()
            severity = str(r.get("severity", "medium")).strip().lower()
            if ioc_type not in IOC_TYPES or not value or severity not in SEVERITIES:
                errors += 1
                continue
            try:
                cur = ctx.conn.execute(
                    "INSERT INTO iocs(ioc_type, value, label, severity, source, note,"
                    " mitre, enabled, builtin, created) VALUES (?,?,?,?,?,?,?,?,0,?)",
                    (ioc_type, value, str(r.get("label", "")).strip(), severity,
                     str(r.get("source", "")).strip() or "import",
                     str(r.get("note", "")).strip(), str(r.get("mitre", "")).strip(),
                     0 if str(r.get("enabled", "1")).lower() in ("0", "false", "no")
                     else 1, utc_now()))
                imported += cur.rowcount
            except Exception:
                skipped += 1
        audit_mod.append(ctx.conn, "IOC_IMPORT", user["name"], user["role"],
                         "WATCHLIST",
                         f"Bulk import ({fmt}): {imported} added, {skipped} duplicates,"
                         f" {errors} invalid",
                         detail={"format": fmt, "imported": imported,
                                "skipped": skipped, "errors": errors})
    ioc_mod._invalidate()
    return {"ok": True, "imported": imported, "duplicates": skipped,
            "invalid": errors}


@router.get("/ioc/export")
def export_iocs(format: str = Query(default="json", max_length=10),
                ctx: rbac.Ctx = Depends(rbac.get_ctx),
                user=Depends(rbac.current_user)):
    """Download the full watchlist (including disabled) as JSON or CSV."""
    data = ioc_mod.load_watchlist(include_disabled=True)
    entries = data.get("entries", [])
    if format == "csv":
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["type", "value", "label", "severity", "source", "note",
                    "mitre", "enabled"])
        for e in entries:
            w.writerow([e.get("type", ""), e.get("value", ""), e.get("label", ""),
                        e.get("severity", ""), e.get("source", ""), e.get("note", ""),
                        e.get("mitre", ""),
                        "1" if e.get("enabled", True) else "0"])
        return Response(
            content=buf.getvalue(),
            media_type="text/csv",
            headers={"Content-Disposition":
                     'attachment; filename="tracevault-ioc-watchlist.csv"'})
    return Response(
        content=json.dumps({"updated": data.get("updated", ""),
                            "note": data.get("note", ""),
                            "entries": entries}, indent=2),
        media_type="application/json",
        headers={"Content-Disposition":
                 'attachment; filename="tracevault-ioc-watchlist.json"'})


@router.post("/ioc/rescan")
def rescan_all(ctx: rbac.Ctx = Depends(rbac.get_ctx),
               user=Depends(rbac.require("INVESTIGATOR", "ADMIN"))):
    """Re-scan every non-encrypted evidence item against the current watchlist.
    New matches raise Security Alerts; sealed items are skipped (noted)."""
    rows = ctx.conn.execute(
        "SELECT id, name, baseline, payload, encrypted, ioc_matches, ioc_flag"
        " FROM evidence ORDER BY rowid").fetchall()
    scanned = sealed_skipped = flagged = new_hits = 0
    results = []
    with transaction(ctx.conn):
        for r in rows:
            if r["encrypted"]:
                sealed_skipped += 1
                continue
            scanned += 1
            matches = ioc_mod.check_evidence(r["baseline"], r["name"],
                                             bytes(r["payload"]))
            try:
                old = json.loads(r["ioc_matches"] or "[]")
            except ValueError:
                old = []
            old_keys = {(m.get("type"), str(m.get("value", "")).lower()) for m in old}
            fresh = [m for m in matches
                     if (m.get("type"), str(m.get("value", "")).lower()) not in old_keys]
            if matches:
                flagged += 1
            if fresh:
                new_hits += len(fresh)
                ctx.conn.execute(
                    "UPDATE evidence SET ioc_matches = ?, ioc_flag = 1 WHERE id = ?",
                    (security_canonical(matches), r["id"]))
                audit_mod.append(ctx.conn, "IOC_MATCH", "system", "SYSTEM", r["id"],
                                 "Re-scan — new watchlist match(es) on existing evidence",
                                 detail={"matches": fresh, "trigger": "rescan",
                                         "by": user["name"]})
                results.append({"evidence_id": r["id"], "new_matches": fresh})
            elif matches and not r["ioc_flag"]:
                ctx.conn.execute(
                    "UPDATE evidence SET ioc_matches = ?, ioc_flag = 1 WHERE id = ?",
                    (security_canonical(matches), r["id"]))
                results.append({"evidence_id": r["id"], "new_matches": []})
        audit_mod.append(ctx.conn, "IOC_RESCAN", user["name"], user["role"],
                         "EVIDENCE",
                         f"Re-scan complete: {scanned} scanned, {flagged} flagged,"
                         f" {new_hits} new match(es), {sealed_skipped} sealed skipped",
                         detail={"scanned": scanned, "flagged": flagged,
                                "new_matches": new_hits,
                                "sealed_skipped": sealed_skipped})
    return {"ok": True, "scanned": scanned, "flagged": flagged,
            "new_matches": new_hits, "sealed_skipped": sealed_skipped,
            "results": results, "at": utc_now()}


def security_canonical(obj) -> str:
    from app.security import canonical
    return canonical(obj)
