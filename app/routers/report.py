"""Report Export — global and PER-CASE forensic reports signed with
HMAC-SHA256, printable HTML, plus verification that rejects any report
modified after export (valid/invalid verdict with case identification).

Per-case format is inspired by NIST SP 800-86 / ISO 27037 practice:
header & metadata → executive summary → evidence inventory →
chain-of-custody timeline → integrity & audit-chain status →
IOC/threat-intel hits → cryptographic signature block & sign-off.
"""
from __future__ import annotations

import hashlib
import html as html_mod
import json

from fastapi import APIRouter, Body, Depends, HTTPException
from fastapi.responses import HTMLResponse, JSONResponse

from app import audit as audit_mod
from app import rbac, security
from app.config import cfg
from app.db import transaction
from app.routers.overview import STATS_SQL, SECURITY_COUNT_SQL

router = APIRouter(tags=["report"])

SCHEMA = "tracevault-forensic-report/2"
CASE_SCHEMA = "tracevault-case-forensic-report/1"


def _key_id() -> str:
    return hashlib.sha256(cfg.report_signing_key).hexdigest()[:12]


def _sign(report: dict) -> dict:
    body = {k: v for k, v in report.items() if k != "signature"}
    report["signature"] = {
        "alg": "HMAC-SHA256",
        "key_id": _key_id(),
        "value": security.hmac_sha256_hex(cfg.report_signing_key,
                                          security.canonical(body)),
        "covers": "canonical JSON of every field except signature itself",
    }
    return report


def report_id_of(report: dict) -> str:
    """Stable unique report id. Case reports hash schema+payload only so the id
    stays identical before/after it is embedded in the body and re-signed."""
    if report.get("schema") == CASE_SCHEMA:
        source = {"schema": CASE_SCHEMA, "payload": report.get("payload")}
    else:
        source = {k: v for k, v in report.items() if k != "signature"}
    return hashlib.sha256(security.canonical(source).encode("utf-8")).hexdigest()


def _store_report(conn, report: dict, kind: str, case_id: str, by: str) -> str:
    rid = report_id_of(report)
    conn.execute(
        "INSERT OR REPLACE INTO reports(report_id, kind, case_id, generated_by,"
        " generated_at, body, signature) VALUES (?,?,?,?,?,?,?)",
        (rid, kind, case_id, by, report.get("exported_at", security.utc_now()),
         security.canonical(report), security.canonical(report.get("signature", {}))))
    return rid


# ==========================================================================
# Global report
# ==========================================================================
def build_report(conn, user) -> dict:
    stats = dict(conn.execute(STATS_SQL).fetchone())
    stats["security_alerts"] = conn.execute(SECURITY_COUNT_SQL).fetchone()["n"]
    cases = [dict(r) for r in conn.execute("SELECT * FROM cases ORDER BY rowid").fetchall()]
    evidence = [dict(r) for r in conn.execute(
        "SELECT id, case_id, name, kind, mime, description, custodian, baseline, status,"
        " registered, verified, observed, bytes, entropy, encrypted, ioc_flag"
        " FROM evidence ORDER BY rowid").fetchall()]
    events = [dict(r) for r in conn.execute("SELECT * FROM audit ORDER BY id").fetchall()]
    chain = audit_mod.verify_chain(events)
    report = {
        "schema": SCHEMA,
        "application": "TraceVault",
        "edition": "Cyber Security Edition",
        "version": "2.0.0",
        "exported_at": security.utc_now(),
        "exported_by": {"username": user["name"], "role": user["role"]},
        "payload": {
            "stats": stats,
            "chain_valid": chain["valid"],
            "chain_checked": chain["checked"],
            "cases": cases,
            "evidence": evidence,
            "events": events,
            "forensic_note": (
                "Integrity hashes verify post-registration bit-level consistency only; "
                "they do not establish provenance. This report is signed with "
                "HMAC-SHA256 over its canonical JSON so any post-export modification "
                "is detectable via /api/report/verify."),
        },
    }
    return _sign(report)


@router.get("/report")
def export_report(ctx: rbac.Ctx = Depends(rbac.get_ctx),
                  user=Depends(rbac.require("INVESTIGATOR", "ADMIN"))):
    with transaction(ctx.conn):
        report = build_report(ctx.conn, user)
        rid = _store_report(ctx.conn, report, "global", "", user["name"])
        audit_mod.append(ctx.conn, "EXPORTED_REPORT", user["name"], user["role"],
                         "REPORT",
                         "Forensic report exported (JSON, HMAC-SHA256 signed)",
                         detail={"schema": SCHEMA, "alg": "HMAC-SHA256",
                                "key_id": _key_id(), "report_id": rid})
    filename = "tracevault-report-" + report["exported_at"].replace(":", "") + ".json"
    return JSONResponse(
        content=report,
        headers={"Content-Disposition": f'attachment; filename="{filename}"',
                 "Cache-Control": "no-store"},
    )


# ==========================================================================
# Per-case report
# ==========================================================================
def build_case_report(conn, user, case_row) -> dict:
    case = dict(case_row)
    evidence = [dict(r) for r in conn.execute(
        "SELECT id, case_id, name, kind, mime, description, custodian, baseline, status,"
        " registered, verified, observed, bytes, entropy, encrypted, ioc_flag,"
        " ioc_matches FROM evidence WHERE case_id = ? ORDER BY rowid",
        (case["id"],)).fetchall()]

    ev_ids = [e["id"] for e in evidence]
    all_events = [dict(r) for r in conn.execute("SELECT * FROM audit ORDER BY id").fetchall()]

    def targets_case(e: dict) -> bool:
        if e["target"] == case["id"] or e["target"] in ev_ids:
            return True
        blob = (e.get("detail") or "") + " " + (e.get("reason") or "")
        return any(eid in blob for eid in ev_ids)

    case_events = [e for e in all_events if targets_case(e)]
    custody_actions = {"REGISTERED_EVIDENCE", "TRANSFERRED_CUSTODY",
                       "DELETED_EVIDENCE", "VERIFIED_INTEGRITY"}
    custody_timeline = [
        {k: e[k] for k in ("id", "ts", "action", "actor", "role", "target",
                           "reason", "previous_custodian", "new_custodian", "hash")}
        for e in case_events if e["action"] in custody_actions]
    verifications = [e for e in case_events if e["action"] == "VERIFIED_INTEGRITY"]
    comparisons = [e for e in all_events
                   if e["action"] == "COMPARISON_RESULT"
                   and any(eid in (e["target"] or "") for eid in ev_ids)]
    chain = audit_mod.verify_chain(all_events)

    ioc_hits = []
    for e in evidence:
        try:
            matches = json.loads(e.get("ioc_matches") or "[]")
        except ValueError:
            matches = []
        if matches:
            ioc_hits.append({"evidence_id": e["id"], "evidence_name": e["name"],
                             "matches": matches})
    ioc_events = [e for e in case_events if e["action"] == "IOC_MATCH"]

    linked = [dict(r) for r in conn.execute(
        "SELECT t.id, t.name, t.year, t.category, t.actor, t.mitre, ct.note, ct.created"
        " FROM case_threats ct JOIN threats t ON t.id = ct.threat_id"
        " WHERE ct.case_id = ? ORDER BY t.year", (case["id"],)).fetchall()]

    inventory = [{
        "evidence_id": e["id"], "filename": e["name"], "type": e["kind"],
        "mime": e["mime"], "size_bytes": e["bytes"], "entropy": e["entropy"],
        "sha256_baseline": e["baseline"], "integrity_status": e["status"],
        "encrypted": bool(e["encrypted"]), "ioc_flagged": bool(e["ioc_flag"]),
        "custodian": e["custodian"], "registered": e["registered"],
        "verified_at": e["verified"],
    } for e in evidence]

    intact = sum(1 for e in evidence if e["status"] == "INTACT")
    tampered = sum(1 for e in evidence if e["status"] == "TAMPERED")

    report = {
        "schema": CASE_SCHEMA,
        "application": "TraceVault",
        "version": "2.0.0",
        "report_id": "",          # filled after signing below
        "exported_at": security.utc_now(),
        "exported_by": {"username": user["name"], "role": user["role"]},
        "payload": {
            "case_header": {
                "case_id": case["id"], "title": case["title"],
                "incident_type": case["incident"], "status": case["status"],
                "lead_investigator": case["lead"], "opened": case["created"],
                "summary": case["summary"],
                "generated_at": security.utc_now(),
            },
            "executive_summary": {
                "scope": (f"This report documents the digital evidence held under "
                          f"{case['id']} ({case['title']}), its integrity state, custody "
                          f"history and associated threat intelligence, for independent "
                          f"verification by third parties."),
                "evidence_total": len(evidence), "intact": intact,
                "tampered": tampered,
                "ioc_flagged": sum(1 for e in evidence if e["ioc_flag"]),
                "custody_events": len(custody_timeline),
            },
            "evidence_inventory": inventory,
            "custody_timeline": custody_timeline,
            "integrity": {
                "audit_chain_valid": chain["valid"],
                "audit_chain_checked": chain["checked"],
                "verifications": [
                    {"event_id": v["id"], "ts": v["ts"], "evidence": v["target"],
                     "result": v["reason"]} for v in verifications],
                "comparison_logs": [
                    {"event_id": c["id"], "ts": c["ts"], "pair": c["target"],
                     "reason": c["reason"], "detail": c["detail"]}
                    for c in comparisons],
                "case_event_count": len(case_events),
            },
            "ioc_threat_intel": {
                "evidence_hits": ioc_hits,
                "ioc_events": [{"event_id": e["id"], "ts": e["ts"],
                                "target": e["target"], "reason": e["reason"]}
                               for e in ioc_events],
                "linked_historical_threats": linked,
            },
            "signoff": {
                "lead_investigator": case["lead"],
                "reviewing_supervisor": "",
                "date": security.utc_now()[:10],
            },
            "forensic_note": (
                "Integrity hashes verify post-registration bit-level consistency only; "
                "they do not establish provenance. Independently verify this report at "
                "POST /api/report/verify (paste JSON or supply report_id)."),
        },
    }
    report = _sign(report)
    report["report_id"] = report_id_of(report)
    # re-sign so the signature also covers report_id
    report = _sign(report)
    return report


@router.get("/reports/case/{case_id}")
def export_case_report(case_id: str, ctx: rbac.Ctx = Depends(rbac.get_ctx),
                       user=Depends(rbac.require("INVESTIGATOR", "ADMIN"))):
    case = ctx.conn.execute("SELECT * FROM cases WHERE id = ?",
                            (case_id,)).fetchone()
    if case is None:
        raise HTTPException(404, "Case not found")
    with transaction(ctx.conn):
        report = build_case_report(ctx.conn, user, case)
        _store_report(ctx.conn, report, "case", case_id, user["name"])
        audit_mod.append(ctx.conn, "EXPORTED_CASE_REPORT", user["name"], user["role"],
                         case_id,
                         "Per-case forensic report exported (JSON, HMAC signed)",
                         detail={"schema": CASE_SCHEMA, "report_id": report["report_id"],
                                "key_id": _key_id()})
    filename = f"tracevault-{case_id}-report-{report['exported_at'].replace(':', '')}.json"
    return JSONResponse(
        content=report,
        headers={"Content-Disposition": f'attachment; filename="{filename}"',
                 "Cache-Control": "no-store"},
    )


def _e(v) -> str:
    return html_mod.escape(str(v if v is not None else ""))


@router.get("/reports/case/{case_id}/html", response_class=HTMLResponse)
def case_report_html(case_id: str, ctx: rbac.Ctx = Depends(rbac.get_ctx),
                     user=Depends(rbac.require("INVESTIGATOR", "ADMIN"))):
    """Printable per-case report — open in browser and Print → Save as PDF."""
    case = ctx.conn.execute("SELECT * FROM cases WHERE id = ?",
                            (case_id,)).fetchone()
    if case is None:
        raise HTTPException(404, "Case not found")
    report = build_case_report(ctx.conn, user, case)
    with transaction(ctx.conn):
        _store_report(ctx.conn, report, "case", case_id, user["name"])
        audit_mod.append(ctx.conn, "EXPORTED_CASE_REPORT", user["name"], user["role"],
                         case_id, "Per-case forensic report rendered (printable HTML)",
                         detail={"format": "html", "report_id": report["report_id"]})
    p = report["payload"]
    h = p["case_header"]
    inv_rows = "".join(
        f"<tr><td>{_e(i['evidence_id'])}</td><td>{_e(i['filename'])}</td>"
        f"<td>{_e(i['type'])} · {_e(i['mime'])}</td><td>{i['size_bytes']}</td>"
        f"<td>{i['entropy']}</td><td class='mono'>{_e(i['sha256_baseline'][:24])}…</td>"
        f"<td><span class='pill {'bad' if i['integrity_status']=='TAMPERED' else 'ok'}'>"
        f"{_e(i['integrity_status'])}</span></td>"
        f"<td>{'ENC ' if i['encrypted'] else ''}{'IOC' if i['ioc_flagged'] else ''}</td></tr>"
        for i in p["evidence_inventory"]) or \
        "<tr><td colspan='8'>No evidence registered</td></tr>"
    tl_rows = "".join(
        f"<tr><td>#{t['id']}</td><td>{_e(t['ts'])}</td><td>{_e(t['action'])}</td>"
        f"<td>{_e(t['actor'])}</td><td>{_e(t['previous_custodian'] or '—')}</td>"
        f"<td>{_e(t['new_custodian'] or '—')}</td><td>{_e(t['reason'])}</td>"
        f"<td class='mono'>{_e(t['hash'][:16])}…</td></tr>"
        for t in p["custody_timeline"]) or \
        "<tr><td colspan='8'>No custody events</td></tr>"
    iv = p["integrity"]
    ioc_html = ""
    for hit in p["ioc_threat_intel"]["evidence_hits"]:
        for m in hit["matches"]:
            ioc_html += (f"<li><b>{_e(m.get('label'))}</b> — {_e(m.get('value'))} "
                         f"<span class='muted'>({e_(m.get('type'))} · "
                         f"severity {_e(m.get('severity'))} · {_e(m.get('source'))}"
                         f"{', MITRE ' + _e(m['mitre']) if m.get('mitre') else ''})</span>"
                         f" → evidence {_e(hit['evidence_id'])}</li>")
    if not ioc_html:
        ioc_html = "<li class='muted'>No IOC hits linked to this case</li>"
    threats_html = "".join(
        f"<li><b>{_e(t['name'])}</b> ({t['year']}) — {_e(t['category'])} · "
        f"{_e(t['actor'])} <span class='muted'>MITRE {_e(t['mitre'])}</span></li>"
        for t in p["ioc_threat_intel"]["linked_historical_threats"]) or \
        "<li class='muted'>No historical attack archetypes linked</li>"
    sig = report["signature"]

    doc = f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<title>TraceVault — Case Report {_e(case_id)}</title><style>
body{{background:#070c0a;color:#dfece6;font:13px/1.55 Consolas,Menlo,monospace;
margin:0;padding:34px;}}
h1{{color:#35e08f;font-size:22px;margin:0 0 4px;letter-spacing:1px;}}
h2{{color:#35e08f;font-size:14px;border-bottom:1px solid #1e3329;
padding-bottom:5px;margin:26px 0 10px;}}
.sub{{color:#8fa79c;margin-bottom:18px;}}
.panel{{background:#0c1410;border:1px solid #1e3329;border-radius:8px;
padding:14px 16px;margin:10px 0;}}
table{{border-collapse:collapse;width:100%;font-size:11.5px;}}
th{{background:#0b5c39;color:#eafff4;text-align:left;padding:6px 8px;}}
td{{border-bottom:1px solid #16241d;padding:5px 8px;vertical-align:top;}}
.mono{{color:#9ad9bd;}}
.muted{{color:#7d938a;}}
.pill{{padding:1px 7px;border-radius:9px;font-size:10.5px;}}
.pill.ok{{border:1px solid #11995e;color:#35e08f;}}
.pill.bad{{border:1px solid #e5484d;color:#ff7b80;}}
.kv{{display:flex;gap:14px;flex-wrap:wrap;}}
.kv div{{min-width:190px;}}
.kv b{{display:block;color:#7d938a;font-size:10px;letter-spacing:1px;}}
.sig{{background:#0a110d;border:1px dashed #11995e;padding:12px;
word-break:break-all;font-size:11px;}}
.signoff{{display:flex;gap:40px;margin-top:26px;}}
.signoff div{{flex:1;border-top:1px solid #35e08f;padding-top:6px;
color:#8fa79c;font-size:11px;}}
footer{{color:#5f746b;font-size:10.5px;margin-top:24px;}}
@media print{{body{{background:#fff;color:#111;padding:10mm;}}
.panel,th,.sig{{background:#f4f7f5;border-color:#bbb;color:#111;}}
h1,h2{{color:#0b5c39;}} .mono{{color:#0b5c39;}} .pill.ok{{color:#0b5c39;}}
.pill.bad{{color:#a01f24;}}}}
</style></head><body>
<h1>TRACEVAULT — DIGITAL EVIDENCE FORENSIC REPORT</h1>
<div class="sub">CASE REPORT · NIST SP 800-86 / ISO 27037 inspired structure ·
schema {_e(report['schema'])}</div>

<div class="panel"><h2 style="margin-top:0">1. CASE HEADER &amp; METADATA</h2>
<div class="kv">
<div><b>CASE ID</b><span class="mono">{_e(h['case_id'])}</span></div>
<div><b>TITLE</b>{_e(h['title'])}</div>
<div><b>INCIDENT TYPE</b>{_e(h['incident_type'])}</div>
<div><b>STATUS</b>{_e(h['status'])}</div>
<div><b>LEAD INVESTIGATOR</b>{_e(h['lead_investigator'])}</div>
<div><b>OPENED</b>{_e(h['opened'])}</div>
<div><b>REPORT GENERATED</b>{_e(report['exported_at'])}</div>
<div><b>REPORT UNIQUE ID</b><span class="mono">{_e(report['report_id'][:24])}…</span></div>
<div><b>GENERATED BY</b>{_e(report['exported_by']['username'])} ({_e(report['exported_by']['role'])})</div>
</div></div>

<div class="panel"><h2 style="margin-top:0">2. EXECUTIVE SUMMARY &amp; SCOPE</h2>
<p>{_e(p['executive_summary']['scope'])}</p>
<div class="kv">
<div><b>EVIDENCE ITEMS</b>{p['executive_summary']['evidence_total']}</div>
<div><b>INTACT</b>{p['executive_summary']['intact']}</div>
<div><b>TAMPERED</b>{p['executive_summary']['tampered']}</div>
<div><b>IOC-FLAGGED</b>{p['executive_summary']['ioc_flagged']}</div>
<div><b>CUSTODY EVENTS</b>{p['executive_summary']['custody_events']}</div>
</div></div>

<div class="panel"><h2 style="margin-top:0">3. EVIDENCE INVENTORY</h2>
<table><tr><th>ID</th><th>FILENAME</th><th>TYPE / MIME</th><th>SIZE (B)</th>
<th>ENTROPY</th><th>SHA-256 BASELINE</th><th>STATUS</th><th>FLAGS</th></tr>
{inv_rows}</table></div>

<div class="panel"><h2 style="margin-top:0">4. CHAIN-OF-CUSTODY TIMELINE</h2>
<table><tr><th>EVT</th><th>TIMESTAMP (UTC)</th><th>ACTION</th><th>ACTOR</th>
<th>PREVIOUS CUSTODIAN</th><th>NEW CUSTODIAN</th><th>REASON</th><th>EVENT HASH</th></tr>
{tl_rows}</table></div>

<div class="panel"><h2 style="margin-top:0">5. INTEGRITY VERIFICATION &amp; AUDIT CHAIN</h2>
<div class="kv">
<div><b>AUDIT CHAIN</b><span class="pill {'ok' if iv['audit_chain_valid'] else 'bad'}">
{'VALID — ' + str(iv['audit_chain_checked']) + ' events verified' if iv['audit_chain_valid'] else 'TAMPERING DETECTED'}</span></div>
<div><b>CASE EVENTS</b>{iv['case_event_count']}</div>
<div><b>INTEGRITY CHECKS</b>{len(iv['verifications'])}</div>
<div><b>COMPARISON LOGS</b>{len(iv['comparison_logs'])}</div>
</div>
<table style="margin-top:10px"><tr><th>#</th><th>UTC</th><th>EVIDENCE</th><th>RESULT</th></tr>
{"".join(f"<tr><td>{v['event_id']}</td><td>{_e(v['ts'])}</td><td>{_e(v['evidence'])}</td><td>{_e(v['result'])}</td></tr>" for v in iv['verifications']) or "<tr><td colspan='4' class='muted'>No verification events</td></tr>"}
</table></div>

<div class="panel"><h2 style="margin-top:0">6. IOC &amp; THREAT INTELLIGENCE</h2>
<ul>{ioc_html}</ul>
<h3 style="color:#35e08f;font-size:12px">Linked historical attack archetypes</h3>
<ul>{threats_html}</ul></div>

<div class="panel"><h2 style="margin-top:0">7. CRYPTOGRAPHIC SIGNATURE &amp; SIGN-OFF</h2>
<div class="sig"><b>{_e(sig['alg'])}</b> · key_id <b>{_e(sig['key_id'])}</b><br>
value: <span class="mono">{_e(sig['value'])}</span><br>
<span class="muted">{_e(sig['covers'])}</span><br>
verify: POST /api/report/verify with this report JSON (or its report_id) —
any modification after export is rejected as INVALID.</div>
<div class="signoff">
<div>LEAD INVESTIGATOR — {_e(p['signoff']['lead_investigator'])}</div>
<div>REVIEWING SUPERVISOR — ______________________</div>
<div>DATE — {_e(p['signoff']['date'])}</div>
</div>
<footer>TraceVault · Digital Evidence Chain-of-Custody Laboratory ·
{_e(report['exported_at'])} · {_e(p['forensic_note'])}</footer>
</body></html>"""
    return HTMLResponse(content=doc, headers={"Cache-Control": "no-store"})


def e_(v) -> str:
    return html_mod.escape(str(v or ""))


# ==========================================================================
# Report history + verification (global or per-case, by JSON or report_id)
# ==========================================================================
@router.get("/reports")
def list_reports(ctx: rbac.Ctx = Depends(rbac.get_ctx),
                 user=Depends(rbac.current_user)):
    rows = ctx.conn.execute(
        "SELECT report_id, kind, case_id, generated_by, generated_at FROM reports"
        " ORDER BY generated_at DESC LIMIT 100").fetchall()
    return {"reports": [dict(r) for r in rows], "total": len(rows)}


def _verify_payload(raw: dict, ctx) -> dict:
    if not isinstance(raw, dict):
        raise HTTPException(400, "Report must be a JSON object")
    signature = raw.get("signature") or {}
    value = str(signature.get("value", ""))
    if not value:
        raise HTTPException(400, "Report carries no signature block")
    if signature.get("alg") != "HMAC-SHA256":
        raise HTTPException(400, "Unsupported signature algorithm")
    body = {k: v for k, v in raw.items() if k != "signature"}
    expected = security.hmac_sha256_hex(cfg.report_signing_key, security.canonical(body))
    valid = security.constant_time_equal(expected, value)
    schema = str(raw.get("schema", ""))
    kind = "case" if schema == CASE_SCHEMA else "global"
    case_id = ""
    case_title = ""
    integrity = {}
    if kind == "case":
        payload = raw.get("payload") or {}
        header = payload.get("case_header") or {}
        case_id = str(header.get("case_id", ""))
        case_title = str(header.get("title", ""))
        exec_s = payload.get("executive_summary") or {}
        integrity = {
            "audit_chain_valid": (payload.get("integrity") or {}).get("audit_chain_valid"),
            "evidence_total": exec_s.get("evidence_total"),
            "intact": exec_s.get("intact"),
            "tampered": exec_s.get("tampered"),
        }
        # cross-check against the live registry when the case still exists
        if case_id and valid:
            row = ctx.conn.execute("SELECT title FROM cases WHERE id = ?",
                                   (case_id,)).fetchone()
            integrity["case_exists"] = row is not None
            if row is not None:
                case_title = row["title"]
    return {
        "valid": valid,
        "reason": ("Signature verified — report is authentic and unmodified."
                   if valid else
                   "SIGNATURE MISMATCH — the report was modified after export, "
                   "or was produced with a different signing key."),
        "kind": kind,
        "report_id": report_id_of(raw),
        "case_id": case_id,
        "case_title": case_title,
        "integrity": integrity,
        "expected_key_id": _key_id(),
        "provided_key_id": signature.get("key_id", ""),
        "signed_by": raw.get("exported_by", {}),
        "exported_at": raw.get("exported_at", ""),
        "schema": schema,
        "verified_by": ctx.user["name"] if ctx.user else "?",
    }


@router.post("/report/verify")
def verify_report(raw: dict = Body(...), ctx: rbac.Ctx = Depends(rbac.get_ctx),
                  user=Depends(rbac.current_user)):
    """Verify an uploaded/pasted report JSON, or look up a stored report by
    {"report_id": "..."} — returns VALID/INVALID with the case it belongs to."""
    ctx.user = user
    if isinstance(raw, dict) and "report_id" in raw and "signature" not in raw:
        rid = str(raw["report_id"]).strip().lower()
        row = ctx.conn.execute("SELECT body FROM reports WHERE report_id = ?",
                               (rid,)).fetchone()
        if row is None:
            raise HTTPException(404, "No stored report with that Report ID")
        try:
            parsed = json.loads(row["body"])
        except ValueError:
            raise HTTPException(500, "Stored report body is corrupt")
        return _verify_payload(parsed, ctx)
    return _verify_payload(raw, ctx)
