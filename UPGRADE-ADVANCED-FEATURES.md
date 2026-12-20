# TraceVault — Advanced Features Upgrade (4-Feature Bundle)

Four advanced capabilities integrated into the existing FastAPI + SQLite +
dark-forensic-UI stack. The dark theme, RBAC roles and the tamper-evident
SHA-256 audit chain are unchanged — every new action writes into the same
append-only ledger.

| # | Feature | Where in the UI |
|---|---|---|
| 1 | Hardened admin auth: TOTP 2FA, step-up re-auth, active sessions, anomaly alerts | Login step-2 + **Security Center** (ADMIN) |
| 2 | Per-case forensic report (NIST SP 800-86 / ISO 27037 style) + verifier | **Report Export** + case detail modal |
| 3 | Threat Archive of major attacks + case archetype linking | **Threat Archive** (sidebar) |
| 4 | Advanced IOC watchlist: CRUD, import/export, re-scan → alerts | **IOC Watchlist** |

---

## Setup

```sh
pip install -r requirements.txt      # now includes pyotp>=3.0 and qrcode[pil]>=7.4
./run.sh                             # http://127.0.0.1:8081
```

Demo accounts (unchanged): `admin / AdminDemo!2026`,
`investigator / InvestigatorDemo!2026`, `viewer / ViewerDemo!2026`.
The server applies schema migrations, the 54-entry IOC watchlist and the
10-threat archive automatically on first start (idempotent seeds).

---

## Feature 1 — Hardened admin authentication

### TOTP 2FA (admin)
1. Sign in as **admin → Security Center → SET UP 2FA**.
2. Scan the QR (otpauth:// URI) with Google Authenticator / Authy / 1Password
   or enter the manual secret; confirm with the live 6-digit code.
3. Ten **single-use backup recovery codes** are shown once (copy / download).
   Store them — each works one time if the device is lost.
4. From now on every admin login shows the **TWO-FACTOR REQUIRED** step:
   `POST /api/login` → `{requires_2fa, pending_token}` → `POST /api/login/2fa`
   with a TOTP code or backup code. A mistyped code can be retried on the same
   challenge (300 s); 5 failures in 15 min → `TWOFA_LOCKOUT` (HTTP 429).
5. Disable: **DISABLE 2FA** with password + live code.

> Demo note: 2FA ships **disabled** so the Quick Demo buttons and automated
> tests keep working. Enable it from Security Center to exercise the flow —
> `tests/smoke-test.sh` always runs on an isolated database where 2FA is off.

### Step-up re-authentication (zero-trust)
- Gated operations: `DELETE /cases/{id}`, `DELETE /evidence/{id}`,
  `POST /users` (create/update/role change/password reset),
  `POST /admin/sessions/revoke`.
- Without a fresh window they answer **403 `STEP-UP REQUIRED…`**
  (audited as `STEP_UP_DENIED`). `POST /auth/step-up` with password (+ TOTP
  when 2FA is on) grants a **5-minute window** (`STEP_UP_TTL_SECONDS`).
- The frontend intercepts that 403 inside `api()`, opens the step-up modal,
  and **retries the original request once** — the user never loses the action.

### Active sessions + anomaly alerts
- `GET /admin/sessions` returns every live session (user, role, IP,
  user-agent, created, expires, current flag, step-up state);
  `POST /admin/sessions/revoke` force-logs-out (step-up gated).
- Sign-in anomaly checks append `LOGIN_NEW_DEVICE` (first time this
  IP/agent combo is seen for the account) and `CONCURRENT_SESSION_ALERT`
  (3+ distinct active devices) to the ledger — both surface as high-severity
  entries in **Security Alerts**, together with `TWOFA_FAILURE`,
  `TWOFA_LOCKOUT` and `STEP_UP_DENIED`.

---

## Feature 2 — Per-case forensic report

- **Generate**: *Report Export → select case → GENERATE REPORT (JSON)*, or
  *case detail modal → GENERATE CASE REPORT*. The response is an
  HMAC-SHA256-signed document (`schema: tracevault-case-forensic-report/1`)
  with a unique **Report ID** = SHA-256 over the payload (64 hex).
- **Print**: *PRINTABLE HTML / PDF* renders the same content as a styled
  print sheet — use the browser's print dialog to save a PDF.
- **Sections** (NIST SP 800-86 / ISO 27037 inspired):
  1. Case header & metadata — case ID, title, status, lead, **report ID**,
     generated-at, signer.
  2. Executive summary & scope.
  3. Evidence inventory — ID, filename, type, size, MIME, entropy,
     SHA-256 baseline, integrity status, encryption / IOC flags.
  4. Chain-of-custody timeline — registrations, transfers, verifications with
     each event's hash and prev-hash link.
  5. Integrity verification — per-item results + **audit-chain verdict**.
  6. IOC hits + linked threat archetypes (from Feature 3).
  7. Signature block — HMAC-SHA256, key ID, verification instructions — plus
     sign-off lines: Lead Investigator · Reviewing Supervisor · Date.
- **Verify**: paste/upload the JSON in *SIGNATURE VERIFICATION*, or use
  *OR VERIFY BY REPORT ID* / *REPORT HISTORY → VERIFY*. The server recomputes
  the HMAC over the canonical body and answers `{valid, kind, report_id,
  case_id, case_title, integrity…}` — any post-export edit flips it to
  INVALID; the case cross-check reports whether the case still exists.

---

## Feature 3 — Threat Archive

- Ten seeded dossiers: **Stuxnet (2010), WannaCry (2017), NotPetya (2017),
  SolarWinds (2020), Equifax (2017), Log4Shell (2021), Colonial Pipeline
  (2021), Target (2013), Yahoo (2013–2016), MoveIT (2023)** — each with year,
  category, threat actor, attack vector, affected sector, how-it-happened
  summary, key IOCs / TTPs (MITRE ATT&CK IDs), forensic artifacts and
  lessons learned.
- Free-text search (name, actor, summary, vector, IOC text, technique) +
  category filter.
- **Link a case** from the dossier or the case detail modal:
  `POST /cases/{id}/threats {threat_id, note}` — e.g. note
  “Similar TTPs to WannaCry”. Links are listed in the case record
  (`GET /cases/{id} → threats[]`) and inside per-case reports (section 6).

---

## Feature 4 — Advanced IOC watchlist

- **54 indicators** across 7 types: `hash` (5), `ip` (5 incl. CIDR ranges),
  `domain` (7), `keyword` (23), `extension` (4 ransomware extensions),
  `lolbin` (5), `tool` (5) — severity LOW/MEDIUM/HIGH/CRITICAL and MITRE
  technique IDs on nearly every entry. Seeded from
  `data/ioc_watchlist.json` (upserted on boot; analyst edits live in SQLite).
- **CRUD** (`POST /ioc`, `PATCH /ioc/{id}`, `DELETE /ioc/{id}`) for
  Investigator/Admin: add typed indicators (hash validated to 64 hex),
  edit label/severity/note/MITRE, enable/disable, delete (built-ins warn
  they return on restart). All writes are audited
  (`IOC_CREATED/UPDATED/DELETED`).
- **Bulk import** `POST /ioc/import` (JSON array or CSV with header
  `type,value,label,severity,source,note,mitre,enabled`) — duplicates skipped,
  invalid rows counted. **Export** `GET /ioc/export?format=json|csv`
  downloads the whole watchlist.
- **Filters**: `GET /ioc/watchlist?type=&severity=&status=&source=` — the UI
  mirrors them as dropdowns + source search.
- **RE-SCAN ALL EVIDENCE** (`POST /ioc/rescan`): scans every non-encrypted
  evidence payload + filename against the current watchlist, updates stored
  matches, raises `IOC_MATCH` alerts for new hits, skips sealed (AES-GCM)
  items and reports `scanned / flagged / new_matches / sealed_skipped`.
- Registration-time scanning, the ad-hoc *LOCAL IOC CHECK* box and the
  EICAR sample button continue to work as before.

---

## Verification / testing

```sh
./tests/smoke-test.sh     # isolated DB+port; now also asserts:
                          #   403 step-up gate → grant → retry → success
```

Manual walkthrough: [`TESTING_CHECKLIST.md`](TESTING_CHECKLIST.md)
**sections 12–16** cover 2FA enrolment/login/backup codes, step-up modals,
session force-logout, threat dossiers + case linking, per-case report
generate/print/verify/tamper/verify-by-ID, and every IOC CRUD/import/export/
re-scan control. Section 11's zero-dead-button sweep still applies.

Regression suites used during development (kept in the session workspace):
49/49 backend endpoint assertions (2FA flow, step-up, sessions, threats,
IOC CRUD, report signing/verification, RBAC, chain validity) and a Playwright
sweep over all 11 views with **0 JS errors**.
