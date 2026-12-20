"""Evidence Locker — registration with metadata extraction, optional AES-GCM
encryption at rest, SHA-256 verification, custody transfer and Admin delete."""
from __future__ import annotations

import json
import secrets

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile
from pydantic import BaseModel, Field

from app import audit as audit_mod
from app import ioc as ioc_mod
from app import rbac, security
from app.config import cfg
from app.db import transaction

router = APIRouter(tags=["evidence"])

FORENSIC_NOTE = ("A hash match verifies post-registration bit-level integrity only; "
                 "it does not establish original source provenance or authorship.")

TRANSFER_NOTE = ("Custody transfers record who held the item before and after the "
                 "handover together with the reason and UTC timestamp.")


class TransferIn(BaseModel):
    custodian: str = Field(min_length=1, max_length=100)
    reason: str = Field(min_length=3, max_length=1000)


def _viewer_log(ctx, target: str, reason: str) -> None:
    if ctx.user and ctx.user["role"] == "VIEWER":
        audit_mod.append(ctx.conn, "VIEWED_RECORD", ctx.user["name"], "VIEWER",
                         target, reason)


def _row_out(row, include_matches: bool = False) -> dict:
    d = {k: row[k] for k in row.keys() if k != "payload"}
    d.pop("ioc_matches_raw", None)
    if include_matches:
        try:
            d["ioc_matches"] = json.loads(row["ioc_matches"] or "[]")
        except ValueError:
            d["ioc_matches"] = []
    else:
        d.pop("ioc_matches", None)
    return d


@router.get("/evidence")
def list_evidence(q: str = Query(default="", max_length=120),
                  status: str = Query(default="", max_length=30),
                  case_id: str = Query(default="", max_length=64),
                  ioc: str = Query(default="", max_length=1),
                  ctx: rbac.Ctx = Depends(rbac.get_ctx),
                  user=Depends(rbac.current_user)):
    ctx.user = user
    sql = ("SELECT e.id, e.case_id, e.name, e.kind, e.mime, e.description, e.custodian,"
           " e.baseline, e.status, e.registered, e.verified, e.observed, e.bytes, e.entropy,"
           " e.encrypted, e.ioc_flag, c.title AS case_title"
           " FROM evidence e LEFT JOIN cases c ON c.id = e.case_id")
    where, args = [], []
    if q:
        like = f"%{q}%"
        where.append("(e.id LIKE ? OR e.name LIKE ? OR e.kind LIKE ? OR e.custodian LIKE ?"
                     " OR e.baseline LIKE ? OR c.title LIKE ?)")
        args += [like] * 6
    if status:
        if status not in ("INTACT", "TAMPERED", "UNVERIFIED"):
            raise HTTPException(400, "Invalid integrity status filter")
        where.append("e.status = ?")
        args.append(status)
    if case_id:
        where.append("e.case_id = ?")
        args.append(case_id)
    if ioc == "1":
        where.append("e.ioc_flag = 1")
    if where:
        sql += " WHERE " + " AND ".join(where)
    sql += " ORDER BY e.rowid DESC"
    rows = [dict(r) for r in ctx.conn.execute(sql, tuple(args)).fetchall()]
    _viewer_log(ctx, "EVIDENCE", "Viewed evidence register")
    return {"evidence": rows, "total": len(rows)}


@router.get("/evidence/{evidence_id}")
def get_evidence(evidence_id: str, ctx: rbac.Ctx = Depends(rbac.get_ctx),
                 user=Depends(rbac.current_user)):
    ctx.user = user
    row = ctx.conn.execute(
        "SELECT e.*, c.title AS case_title FROM evidence e"
        " LEFT JOIN cases c ON c.id = e.case_id WHERE e.id = ?", (evidence_id,)).fetchone()
    if row is None:
        raise HTTPException(404, "Evidence not found")
    out = _row_out(row, include_matches=True)
    out["forensic_note"] = FORENSIC_NOTE
    _viewer_log(ctx, evidence_id, "Viewed evidence record")
    return out


@router.get("/evidence/{evidence_id}/timeline")
def timeline(evidence_id: str, ctx: rbac.Ctx = Depends(rbac.get_ctx),
             user=Depends(rbac.current_user)):
    ctx.user = user
    exists = ctx.conn.execute("SELECT id FROM evidence WHERE id = ?",
                              (evidence_id,)).fetchone()
    if exists is None:
        raise HTTPException(404, "Evidence not found")
    events = [dict(r) for r in ctx.conn.execute(
        "SELECT * FROM audit WHERE target = ? ORDER BY id", (evidence_id,)).fetchall()]
    return {"evidence_id": evidence_id, "events": events,
            "transfer_note": TRANSFER_NOTE}


@router.post("/evidence", status_code=201)
def register_evidence(
    case_id: str = Form(..., max_length=64),
    name: str = Form(default="", max_length=200),
    kind: str = Form(default="Artifact", max_length=80),
    description: str = Form(default="", max_length=2000),
    custodian: str = Form(..., max_length=100),
    payload: str = Form(default=""),
    encrypt: str = Form(default="0", max_length=1),
    file: UploadFile | None = File(default=None),
    ctx: rbac.Ctx = Depends(rbac.get_ctx),
    user=Depends(rbac.require("INVESTIGATOR", "ADMIN")),
):
    """Register a file upload or a text payload. Extracts size, MIME type,
    SHA-256 baseline and Shannon entropy; optionally seals the bytes with
    AES-256-GCM at rest; scans the content against the local IOC watchlist."""
    case = ctx.conn.execute("SELECT id FROM cases WHERE id = ?", (case_id,)).fetchone()
    if case is None:
        raise HTTPException(404, "Case not found — register or select a case first")

    data: bytes | None = None
    if file is not None and getattr(file, "filename", ""):
        data = file.file.read(cfg.max_evidence_bytes + 1)
        if len(data) > cfg.max_evidence_bytes:
            raise HTTPException(413, f"Evidence exceeds {cfg.max_evidence_bytes // (1024*1024)} MiB limit")
        if not name:
            name = file.filename
    if data is None:
        if payload:
            data = payload.encode("utf-8")
        else:
            raise HTTPException(400, "Provide a file upload or a text payload")
    if not data:
        raise HTTPException(400, "Evidence payload is empty")
    if not name:
        raise HTTPException(400, "Evidence name is required")
    if not custodian.strip():
        raise HTTPException(400, "Custodian is required")

    mime = security.sniff_mime(name, data)
    baseline = security.sha256_hex(data)
    entropy = round(security.shannon_entropy(data), 4)
    matches = ioc_mod.check_evidence(baseline, name, data)
    encrypt_flag = encrypt in ("1", "true", "True", "on")
    stored = security.aes_gcm_seal(cfg.evidence_aes_key, data) if encrypt_flag else data
    evidence_id = "EV-" + secrets.token_hex(5)

    with transaction(ctx.conn):
        ctx.conn.execute(
            "INSERT INTO evidence(id, case_id, name, kind, mime, description, custodian,"
            " baseline, status, registered, verified, observed, bytes, entropy, encrypted,"
            " ioc_flag, ioc_matches, payload) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (evidence_id, case_id, name.strip(), kind.strip() or "Artifact", mime,
             description.strip(), custodian.strip(), baseline, "UNVERIFIED",
             security.utc_now(), "", "", len(data), entropy, 1 if encrypt_flag else 0,
             1 if matches else 0, audit_mod.canonical(matches), stored),
        )
        audit_mod.append(ctx.conn, "REGISTERED_EVIDENCE", user["name"], user["role"],
                         evidence_id,
                         f"Computed SHA-256 baseline; linked to {case_id}",
                         detail={"mime": mime, "bytes": len(data), "entropy": entropy,
                                "encrypted": bool(encrypt_flag),
                                "ioc_matches": len(matches), "name": name.strip()})
        if matches:
            audit_mod.append(ctx.conn, "IOC_MATCH", "system", "SYSTEM", evidence_id,
                             "Local IOC watchlist hit at registration",
                             detail={"matches": matches, "where": "registration"})

    return {
        "id": evidence_id, "baseline": baseline, "mime": mime, "bytes": len(data),
        "entropy": entropy, "encrypted": encrypt_flag, "ioc_flag": 1 if matches else 0,
        "ioc_matches": matches, "status": "UNVERIFIED",
        "forensic_note": FORENSIC_NOTE,
    }


@router.post("/evidence/{evidence_id}/verify")
def verify_evidence(evidence_id: str, ctx: rbac.Ctx = Depends(rbac.get_ctx),
                    user=Depends(rbac.require("INVESTIGATOR", "ADMIN"))):
    with transaction(ctx.conn):
        row = ctx.conn.execute("SELECT * FROM evidence WHERE id = ?",
                               (evidence_id,)).fetchone()
        if row is None:
            raise HTTPException(404, "Evidence not found")
        decrypt_ok = True
        try:
            data = security.evidence_bytes(row)
        except Exception:
            data = b""
            decrypt_ok = False  # AES-GCM authentication failed => tampered/replaced
        observed = security.sha256_hex(data) if decrypt_ok else ""
        status = "INTACT" if (decrypt_ok and observed == row["baseline"]) else "TAMPERED"
        ts = security.utc_now()
        ctx.conn.execute(
            "UPDATE evidence SET status = ?, verified = ?, observed = ? WHERE id = ?",
            (status, ts, observed, evidence_id),
        )
        note = FORENSIC_NOTE
        if not decrypt_ok:
            note = ("AES-GCM authentication failed — the sealed ciphertext or key material "
                    "does not verify; treat the item as TAMPERED.")
        audit_mod.append(ctx.conn, "VERIFIED_INTEGRITY", user["name"], user["role"],
                         evidence_id,
                         f"{status} . SHA-256 observed: {observed or 'unavailable'}",
                         detail={"status": status, "observed": observed,
                                "decrypt_ok": decrypt_ok})
    return {"status": status, "baseline": row["baseline"], "observed": observed,
            "timestamp": ts, "forensic_note": note}


@router.post("/evidence/{evidence_id}/transfer")
def transfer_custody(evidence_id: str, payload: TransferIn,
                     ctx: rbac.Ctx = Depends(rbac.get_ctx),
                     user=Depends(rbac.require("INVESTIGATOR", "ADMIN"))):
    new_custodian = payload.custodian.strip()
    with transaction(ctx.conn):
        row = ctx.conn.execute("SELECT custodian FROM evidence WHERE id = ?",
                               (evidence_id,)).fetchone()
        if row is None:
            raise HTTPException(404, "Evidence not found")
        previous = row["custodian"]
        if new_custodian == previous:
            raise HTTPException(400, "New custodian must differ from the current custodian")
        ctx.conn.execute("UPDATE evidence SET custodian = ? WHERE id = ?",
                         (new_custodian, evidence_id))
        audit_mod.append(ctx.conn, "TRANSFERRED_CUSTODY", user["name"], user["role"],
                         evidence_id, payload.reason.strip(),
                         previous, new_custodian)
    return {"previous": previous, "current": new_custodian,
            "transfer_note": TRANSFER_NOTE}


@router.delete("/evidence/{evidence_id}")
def delete_evidence(evidence_id: str, ctx: rbac.Ctx = Depends(rbac.get_ctx),
                    user=Depends(rbac.require("ADMIN")),
                    _step_up=Depends(rbac.require_step_up)):
    """Transactional Admin-only delete (step-up re-auth required).
    The append-only ledger keeps history."""
    with transaction(ctx.conn):
        row = ctx.conn.execute("SELECT name, case_id FROM evidence WHERE id = ?",
                               (evidence_id,)).fetchone()
        if row is None:
            raise HTTPException(404, "Evidence not found")
        ctx.conn.execute("DELETE FROM evidence WHERE id = ?", (evidence_id,))
        audit_mod.append(ctx.conn, "DELETED_EVIDENCE", user["name"], user["role"],
                         evidence_id,
                         f"Admin delete — removed {row['name']} from {row['case_id']}",
                         detail={"name": row["name"], "case_id": row["case_id"],
                                "audit_preserved": True})
    return {"ok": True}
