"""Two-File Comparator — side-by-side forensic comparison of a Baseline/Source
against a Target/Suspect, with an optional signed entry in the custody log.

No raw file bytes are ever stored by this endpoint: only digests, sizes,
entropy scores and the verdict are retained when a result is recorded.
"""
from __future__ import annotations

import re
import secrets

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile
from pydantic import BaseModel, Field

from app import audit as audit_mod
from app import rbac, security
from app.config import cfg
from app.db import transaction

router = APIRouter(tags=["comparator"])

HEX64 = re.compile(r"^[a-fA-F0-9]{64}$")
COMPARE_NOTE = ("Comparison is bit-level: equal SHA-256 digests imply identical bytes, "
                "not a shared origin, author or intent.")


def _side_meta(name: str, data: bytes) -> dict:
    return {
        "name": name,
        "sha256": security.sha256_hex(data),
        "bytes": len(data),
        "entropy": round(security.shannon_entropy(data), 4),
        "mime": security.sniff_mime(name, data),
    }


def _read_side(file: UploadFile | None, text: str, label: str) -> tuple[str, bytes]:
    if file is not None and getattr(file, "filename", ""):
        data = file.file.read(cfg.max_evidence_bytes + 1)
        if len(data) > cfg.max_evidence_bytes:
            raise HTTPException(413, f"{label} exceeds the size limit")
        return file.filename, data
    if text:
        return f"{label.lower()}_input.txt", text.encode("utf-8")
    raise HTTPException(400, f"Provide a file or pasted text for the {label} side")


@router.post("/compare")
def compare(
    baseline_text: str = Form(default=""),
    target_text: str = Form(default=""),
    baseline_file: UploadFile | None = File(default=None),
    target_file: UploadFile | None = File(default=None),
    ctx: rbac.Ctx = Depends(rbac.get_ctx),
    user=Depends(rbac.require("INVESTIGATOR", "ADMIN")),
):
    b_name, b_data = _read_side(baseline_file, baseline_text, "Baseline")
    t_name, t_data = _read_side(target_file, target_text, "Target")
    baseline = _side_meta(b_name, b_data)
    target = _side_meta(t_name, t_data)
    verdict = "MATCH" if baseline["sha256"] == target["sha256"] else "MISMATCH"
    return {
        "baseline": baseline,
        "target": target,
        "verdict": verdict,
        "compared_at": security.utc_now(),
        "compared_by": user["name"],
        "forensic_note": COMPARE_NOTE,
    }


class RecordIn(BaseModel):
    baseline_sha256: str = Field(max_length=64)
    target_sha256: str = Field(max_length=64)
    verdict: str = Field(max_length=10)
    reason: str = Field(min_length=3, max_length=1000)
    baseline_name: str = Field(default="", max_length=200)
    target_name: str = Field(default="", max_length=200)
    baseline_bytes: int = Field(default=0, ge=0)
    target_bytes: int = Field(default=0, ge=0)
    baseline_entropy: float = Field(default=0.0, ge=0.0, le=8.0)
    target_entropy: float = Field(default=0.0, ge=0.0, le=8.0)


@router.post("/compare/record")
def record_comparison(payload: RecordIn, ctx: rbac.Ctx = Depends(rbac.get_ctx),
                      user=Depends(rbac.require("INVESTIGATOR", "ADMIN"))):
    """Write the comparison verdict into the hash-chained custody log.
    Stores digests, verdict, reason, actor and timestamp — never file bytes."""
    if not HEX64.match(payload.baseline_sha256 or "") or not HEX64.match(payload.target_sha256 or ""):
        raise HTTPException(400, "Both digests must be 64-character hex SHA-256 values")
    verdict = payload.verdict.upper()
    if verdict not in ("MATCH", "MISMATCH"):
        raise HTTPException(400, "Verdict must be MATCH or MISMATCH")
    if verdict == "MATCH" and payload.baseline_sha256.lower() != payload.target_sha256.lower():
        raise HTTPException(400, "MATCH verdict requires identical digests")
    if verdict == "MISMATCH" and payload.baseline_sha256.lower() == payload.target_sha256.lower():
        raise HTTPException(400, "MISMATCH verdict requires different digests")

    with transaction(ctx.conn):
        event_id = audit_mod.append(
            ctx.conn, "COMPARISON_RESULT", user["name"], user["role"], "TWO-FILE-COMPARATOR",
            payload.reason.strip(),
            detail={
                "baseline_sha256": payload.baseline_sha256.lower(),
                "target_sha256": payload.target_sha256.lower(),
                "verdict": verdict,
                "baseline_name": payload.baseline_name,
                "target_name": payload.target_name,
                "baseline_bytes": payload.baseline_bytes,
                "target_bytes": payload.target_bytes,
                "baseline_entropy": payload.baseline_entropy,
                "target_entropy": payload.target_entropy,
                "recorded_at": security.utc_now(),
            },
        )
    return {"ok": True, "event_id": event_id, "verdict": verdict}
