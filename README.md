# TRACEVAULT v2 — Cyber Security Edition

A digital-evidence **chain-of-custody laboratory** for an Introduction to Cyber
Security course. TraceVault keeps the original project's identity — dark
forensic UI, TRACEVAULT branding, sidebar layout, multi-role access, Case
Registry, Evidence Locker, SHA-256 integrity verification, Custody Transfer,
Two-File Comparator, hash-chained Audit Trail and signed Report Export — and
upgrades the stack into a modular, security-hardened backend with **no dead
buttons**: every control in the UI talks to a real API endpoint.

> The original C++ reference implementation is preserved in [`legacy/`](legacy/)
> (`main.cpp`, `httplib.h`, `smoke-test.sh`, `README.original.md`).

## Quick start (http://127.0.0.1:8081)

```sh
# requirements: Python 3.11+
pip install -r requirements.txt

# run (creates .env from .env.example on first run, seeds the demo lab)
./run.sh
```

Open **http://127.0.0.1:8081** (or `http://localhost:8081`). The server binds
`0.0.0.0` so hosted previews work too.

### Run in VS Code

1. **File → Open Folder…** → select the `tracevault` folder.
2. Install the **Python** extension (Microsoft) when prompted, and pick an
   interpreter (`Ctrl/Cmd+Shift+P` → *Python: Select Interpreter*).
3. Open the integrated terminal (**Ctrl+`** / **Ctrl+Shift+`**) and run:

   ```sh
   python3 -m pip install -r requirements.txt   # once
   ./run.sh                                     # start the server
   ```

   On Windows (no bash), run:
   ```powershell
   py -m pip install -r requirements.txt
   py -m uvicorn app.main:app --host 0.0.0.0 --port 8081
   ```
4. Browse to **http://127.0.0.1:8081** — or just press **F5**: the bundled
   *TraceVault: Run on http://127.0.0.1:8081* debug config starts uvicorn with
   auto-reload and opens the browser automatically when the server is ready.
   (Terminal → Run Task… offers *install dependencies*, *run server* and
   *run smoke test* as one-click tasks.)

| Username | Demo password | Role | Can |
|---|---|---|---|
| `admin` | `AdminDemo!2026` | ADMIN | everything + deletes + user management |
| `investigator` | `InvestigatorDemo!2026` | INVESTIGATOR | create/verify/transfer/compare/export |
| `viewer` | `ViewerDemo!2026` | VIEWER | read-only (reads are audited as `VIEWED_RECORD`) |

The login screen's **Quick Demo Access** buttons authenticate against the real
API. `TRACEVAULT_DEMO=1` (default in `.env.example`) seeds 4 fictional cases and
8 synthetic artifacts — including one deliberately **TAMPERED** item (`EV-008`),
one **AES-GCM sealed** item (`EV-004`) and two **IOC-flagged** items. Set
`TRACEVAULT_DEMO=0` for a clean lab with accounts only.

## What was upgraded

**Authentication & sessions**
- Argon2id password hashing (per-password random salt embedded in the hash).
- Brute-force protection: 5 failed attempts / 15 min window → 15 min lockout
  (`429`), every failure and lockout written to the audit ledger.
- Sessions are server-side rows keyed by SHA-256 token digests, delivered as an
  **HttpOnly cookie** (`SameSite` from env, `Secure` set only when the request is
  HTTPS — safe on `127.0.0.1`, `localhost` and preview frames) **plus** a
  short-lived bearer token fallback in the login response for sandboxed frames
  where cookies are unavailable. Both channels survive page reloads; role or
  password changes revoke that account's sessions immediately.

**RBAC (server-side, every endpoint)**
- `ADMIN` / `INVESTIGATOR` / `VIEWER` declared per route. Any denied attempt
  returns **403 Forbidden** and appends an **`UNAUTHORIZED_ACTION_ATTEMPT`**
  event to the hash-chained ledger (committed independently of the rejection).

**Evidence Locker**
- Metadata extraction: size, MIME (magic-byte sniffing), SHA-256 baseline,
  **Shannon entropy** (flags packed/encrypted-looking content).
- Optional **AES-256-GCM encryption at rest** (`EVIDENCE_AES_KEY` in `.env`);
  verification decrypts first and treats GCM auth failure as TAMPERED.
- Verify button (`INTACT`/`TAMPERED`), custody transfer + timeline, IOC scan at
  registration, **Admin-only transactional delete** with typed confirmation.

**Two-File Comparator** (the only comparison tool — no standalone Hash Compare)
- Side-by-side Baseline/Source vs Target/Suspect: SHA-256, size, entropy, MIME,
  exact MATCH/MISMATCH verdict, and a working **Record Result to Custody Log**
  button that stores digests, verdict, reason, actor and timestamp — never raw
  bytes.

**Custody Audit Trail**
- Append-only table (SQLite triggers reject `UPDATE`/`DELETE`), every event
  hash-chained `prev_hash → hash` over a canonical JSON encoding.
- Filters by event type / actor / target / free text and a working
  **Verify Audit Chain Integrity** button that re-derives every link and
  highlights the broken row if tampering occurred.

**Report Export & Verification**
- JSON forensic report (cases, evidence metadata, full ledger, stats) signed
  with **HMAC-SHA256** over the canonical body using the persistent
  `REPORT_SIGNING_KEY`. `POST /api/report/verify` rejects any modified report.
  A printable summary is generated client-side (`Printable Summary` → print).

**Cyber-security features**
- **Local IOC watchlist** (`data/ioc_watchlist.json`): hashes (incl. EICAR),
  IPs/CIDR, domains, keywords — checked at registration and on demand; matches
  raise warning badges and `IOC_MATCH` events.
- **Security Alerts feed**: failed logins, lockouts, RBAC denials, tampered
  verifications and IOC hits with severity, surfaced live in the dashboard.

## Advanced features (4-feature upgrade)

**1 · Hardened admin authentication (Security Center, ADMIN only)**
- **TOTP two-factor for admins**: *Security Center → SET UP 2FA* shows an
  otpauth QR (Google Authenticator / Authy / 1Password) + manual secret; a live
  6-digit code enables 2FA and issues **10 single-use backup recovery codes**
  (shown once, downloadable). From then on `POST /api/login` answers
  `requires_2fa` and the login screen shows a second step — every admin login
  needs the code (or a backup code). Wrong codes are rate-limited (5 fails →
  15 min `TWOFA_LOCKOUT`); a mistyped code can be retried on the same
  challenge. Disable requires password + live code (the demo instance ships
  with 2FA off so the quick-demo buttons keep working — enable it from
  Security Center to see the full flow).
- **Step-up re-authentication**: destructive/privileged operations — delete
  case, delete evidence, create/update user (role & password reset), force
  logout — return **403 `STEP-UP REQUIRED`** until the session re-authenticates
  with password (+ TOTP when 2FA is on). The UI intercepts the 403, opens a
  step-up modal and retries the original action automatically. Each grant is
  valid for 5 minutes (`STEP_UP_TTL_SECONDS`).
- **Active session tracking**: sign-in time, IP, user-agent, expiry per
  session — *Security Center → ACTIVE SESSIONS* lists them with a **FORCE
  LOGOUT** button (step-up gated) and marks the current device.
- **New security alerts**: `LOGIN_NEW_DEVICE`, `CONCURRENT_SESSION_ALERT`,
  `TWOFA_FAILURE`, `TWOFA_LOCKOUT`, `STEP_UP_DENIED` — all feed the Security
  Alerts view with severity.

**2 · Per-case forensic report (NIST SP 800-86 / ISO 27037 inspired)**
- *Report Export → PER-CASE FORENSIC REPORT*: pick a case → **GENERATE REPORT
  (JSON)** downloads an HMAC-SHA256-signed report with a unique 64-hex
  **Report ID**; **PRINTABLE HTML / PDF** opens a formatted print sheet
  (browser print → PDF). The same action lives inside every case detail modal
  (*GENERATE CASE REPORT* / *PRINTABLE HTML*).
- Seven sections: ① case header + report ID + generated-at ② executive summary
  & scope ③ evidence inventory (ID, filename/type, size, MIME, entropy,
  SHA-256 baseline, integrity, ENC/IOC flags) ④ chain-of-custody timeline with
  event hashes ⑤ integrity verification + audit-chain verdict ⑥ IOC hits +
  linked threat archetypes ⑦ signature block (key ID, verify instructions) +
  sign-off lines (Lead Investigator · Reviewing Supervisor · Date).
- **Verification**: paste/upload any case or global report JSON — or enter the
  **Report ID** (*OR VERIFY BY REPORT ID* / Report History → VERIFY) — for a
  VALID/INVALID verdict including **which case it belongs to** and its
  integrity status. Any post-export modification is rejected.

**3 · Threat Archive (new sidebar view)**
- Searchable/filterable dossiers of ten major attacks — Stuxnet, WannaCry,
  NotPetya, SolarWinds, Equifax, Log4Shell, Colonial Pipeline, Target, Yahoo,
  MoveIT — each with year, category, threat actor, vector, affected sector,
  how-it-happened summary, key IOCs/TTPs with **MITRE ATT&CK technique IDs**,
  forensic artifacts and lessons learned.
- Link any TRACEVAULT case to an attack archetype from the dossier or the case
  detail modal (e.g. *“Similar TTPs to WannaCry”*) — links appear in the case
  record and inside per-case reports (section 6).

**4 · Advanced IOC watchlist**
- 54 categorized indicators: malicious hashes, C2 domains, suspicious IP/CIDR
  ranges, ransomware extensions, LOLBins, tool keywords, phishing patterns —
  each with **LOW/MEDIUM/HIGH/CRITICAL severity** and MITRE tactic/technique
  IDs (T1059, T1486, …).
- Full **CRUD** for Investigator/Admin (add · edit label/severity/note/MITRE ·
  enable/disable · delete), **bulk import** (JSON/CSV) and **export**
  (JSON/CSV), filters by type/severity/state/source, and **RE-SCAN ALL
  EVIDENCE** which scans every non-encrypted item and auto-raises Security
  Alerts for new matches (sealed items are skipped and counted).

## Configuration (`.env` / `.env.example`)

| Key | Default | Purpose |
|---|---|---|
| `TRACEVAULT_HOST` / `TRACEVAULT_PORT` | `0.0.0.0` / `8081` | bind address |
| `TRACEVAULT_DB` | `data/tracevault.db` | SQLite path (WAL) |
| `SESSION_SECRET` | auto-generated | session integrity secret |
| `REPORT_SIGNING_KEY` | auto-generated | persistent HMAC report key |
| `EVIDENCE_AES_KEY` | auto-generated | AES-256-GCM key for sealed evidence |
| `SESSION_TTL_HOURS` | `8` | session lifetime |
| `COOKIE_SECURE` / `COOKIE_SAMESITE` | `auto` / `Lax` | cookie policy (`auto` = Secure only on HTTPS) |
| `LOGIN_MAX_ATTEMPTS` / `LOGIN_LOCKOUT_SECONDS` | `5` / `900` | brute-force lockout |
| `MAX_EVIDENCE_BYTES` | `10485760` | upload cap (10 MiB) |
| `TRACEVAULT_DEMO` | `1` | seed demo cases/evidence |

Empty secrets are generated on first run and appended to `.env`, so report
signatures and sealed evidence stay valid across restarts.

## Project layout

```
tracevault/
├── app/
│   ├── main.py            # FastAPI app, error handlers, static mount
│   ├── config.py          # env-driven settings + secret bootstrap
│   ├── db.py              # schema, transactions, demo seed
│   ├── security.py        # Argon2, sessions, lockout, AES-GCM, entropy, HMAC
│   ├── audit.py           # hash-chained append-only ledger + verification
│   ├── rbac.py            # per-route role enforcement + 403 auditing
│   ├── ioc.py             # local IOC watchlist matching engine
│   └── routers/           # auth, users, overview, cases, evidence,
│                          # comparator, audit_trail, report, ioc_check, alerts
├── public/                # dependency-free dark forensic frontend
├── data/ioc_watchlist.json
├── tests/smoke-test.sh    # automated end-to-end test
├── legacy/                # original C++ reference implementation
├── .env.example  requirements.txt  run.sh
├── README.md  TESTING_CHECKLIST.md
```

## API summary (all under `/api`, cookie or `Authorization: Bearer`)

| Method & path | Roles | Purpose |
|---|---|---|
| `POST /login` · `POST /logout` · `GET /me` | public / any | session lifecycle |
| `GET /overview` | any | live stats, chain badge, recent activity, alerts |
| `GET/POST /cases`, `GET /cases/{id}` | any / INV+ | registry, search, create |
| `PATCH /cases/{id}/status`, `DELETE /cases/{id}` | INV+ / ADMIN | transitions, transactional delete |
| `GET/POST /evidence` | any / INV+ | register file/text with metadata + IOC scan |
| `POST /evidence/{id}/verify` · `/transfer` | INV+ | SHA-256 check, custody handover |
| `GET /evidence/{id}` · `/timeline` · `DELETE /evidence/{id}` | any / ADMIN | detail, timeline, admin delete |
| `POST /compare` · `POST /compare/record` | INV+ | two-file comparison, custody-log entry |
| `GET /audit` · `POST /audit/verify` | any | filtered ledger, chain integrity check |
| `GET /report` · `POST /report/verify` | INV+ / any | signed export, signature rejection |
| `GET /ioc/watchlist` · `POST /ioc/check` | any | local IOC data and scanning |
| `GET /alerts` | any | security alerts feed |
| `GET/POST /users` | ADMIN | directory + create/update (revokes sessions) |
| `POST /login/2fa` · `GET /auth/2fa/status` | public / any | TOTP second factor |
| `GET/POST /admin/2fa/setup` · `POST /admin/2fa/enable`/`disable` | ADMIN | QR enrolment, backup codes |
| `POST /auth/step-up` | any | password (+TOTP) re-auth → 5-min window |
| `GET /admin/sessions` · `POST /admin/sessions/revoke` | ADMIN | active sessions, force logout |
| `GET /threats` · `GET /threats/{id}` | any | threat archive search/dossier |
| `POST/DELETE /cases/{id}/threats` | INV+ | link/unlink attack archetype |
| `GET /reports/case/{id}` · `/html` · `GET /reports` | INV+ / any | per-case signed report, printable HTML, history |
| `POST /ioc` · `PATCH/DELETE /ioc/{id}` | INV+ | indicator CRUD |
| `POST /ioc/import` · `GET /ioc/export` | INV+ / any | bulk import, JSON/CSV export |
| `POST /ioc/rescan` | INV+ | re-scan all evidence → new IOC_MATCH alerts |

Errors always return `{"error": "…"}` with proper status codes
(`400/401/403/404/413/429/500`). Privileged writes answer `403 STEP-UP
REQUIRED…` until `POST /auth/step-up` succeeds.

## Testing

```sh
./tests/smoke-test.sh        # automated end-to-end (curl + jq, isolated DB/port)
                             # incl. step-up gate (403 → grant → retry) checks
```

Then walk through [`TESTING_CHECKLIST.md`](TESTING_CHECKLIST.md) to verify every
button, RBAC rule and security feature in the UI — sections 12–16 cover the
four advanced features (2FA, step-up/sessions, threat archive, per-case
reports, advanced IOC). See `UPGRADE-ADVANCED-FEATURES.md` for the full
feature/verification guide.

## Security boundaries (read before grading)

- Integrity hashes prove **bit-level consistency since registration** — not
  provenance, authorship or authenticity.
- The ledger is tamper-evident **relative to a trusted checkpoint**: an
  operator with DB access could rebuild a chain; real deployments need
  externally anchored checkpoints, TLS, secret management and storage hardening.
- Demo passwords are documented on purpose — this is a training instance.
  Do not store real evidence in it.
