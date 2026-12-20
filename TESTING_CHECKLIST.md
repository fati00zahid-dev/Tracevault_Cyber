# TraceVault v2 — End-to-End Testing Checklist

Run `./run.sh`, open **http://127.0.0.1:8081**, and walk this list.
Legend: ✅ expected result. Roles: **A**=admin, **I**=investigator, **V**=viewer.

## 0. Login & session persistence
- [ ] Login screen shows TRACEVAULT branding and **Quick Demo Access** buttons.
- [ ] **Quick Demo → INVESTIGATOR** signs in against the real API and lands on Command Overview.
- [ ] **Reload the page (F5)** — session persists (no re-login) on `127.0.0.1:8081`, `localhost:8081`, and in a preview frame.
- [ ] Cookie `tv_session` exists with `HttpOnly`; `Secure` appears **only** over HTTPS (`COOKIE_SECURE=auto`).
- [ ] Wrong password → red inline error + `FAILED_LOGIN` toast; **5 consecutive failures → 429 lockout** (try on a throwaway username) and a `LOGIN_LOCKOUT` alert appears in Security Alerts.
- [ ] **EXIT** revokes the session server-side (back-then-forward shows login; old token now returns 401).

## 1. Command Overview (live dashboard)
- [ ] Stat cards show TOTAL CASES, EVIDENCE ITEMS, **INTACT** vs **TAMPERED**, CUSTODY TRANSFERS, SECURITY ALERTS.
- [ ] **AUDIT CHAIN** card shows `✔ VALID` with event count; sidebar footer dot is green (`CHAIN VALID · N EVT`).
- [ ] Cards refresh automatically every 8 s (`LIVE` chip) — create a case elsewhere and watch the count tick.
- [ ] Recent Activity and Security Alerts feeds populate; **OPEN TRAIL / VIEW ALL** navigate correctly.
- [ ] Active Cases rows open the case detail modal; quick actions **NEW CASE / REGISTER EVIDENCE / RUN COMPARISON / EXPORT REPORT / VERIFY CHAIN** all work (hidden for viewer).

## 2. Case Registry
- [ ] Table lists cases with status pills (OPEN / UNDER INVESTIGATION / CLOSED).
- [ ] **Search box** (id/title/incident/lead) and **status filter** narrow results live.
- [ ] **NEW CASE** (I/A) creates a case → toast + row appears (403 + `UNAUTHORIZED_ACTION_ATTEMPT` if forced as V).
- [ ] **⟳ STATUS** (I/A) cycles OPEN → UNDER INVESTIGATION → CLOSED with toast.
- [ ] **VIEW** opens the detail modal: metadata + linked evidence list (evidence links open the locker detail).
- [ ] **🗑 delete** shows only for **A**: typed-confirmation modal; typing the exact case ID enables delete; deleting removes the case **and** its evidence in one transaction while `DELETED_CASE` lands in the ledger (chain stays VALID).

## 3. Evidence Locker
- [ ] Table shows ID, name/case, state pill, size, **entropy**, truncated **SHA-256** (click = copy), **ENC**/**IOC** badges, custodian.
- [ ] Filters: search, state (INTACT/TAMPERED/UNVERIFIED), IOC flagged-only; **REFRESH** works.
- [ ] **REGISTER EVIDENCE** (I/A): file upload **and** text payload modes; case select; optional **🔒 AES-256-GCM seal** checkbox; submit → toast with SHA-256 + entropy; **ENC** badge appears when sealed; **IOC badge + warning toast** when content matches the watchlist.
- [ ] **OPEN** detail: full metadata, baseline, entropy, description, IOC match list (if flagged).
- [ ] **VERIFY SHA-256 NOW** → `✔ INTACT` banner with observed digest — or `✘ TAMPERED` for `EV-008` (seeded) with the forensic note.
- [ ] **CUSTODY TRANSFER** (I/A): new custodian + reason → toast; timeline gains a `CUSTODY TRANSFER` node showing `previous → new`, actor, UTC time and event hash.
- [ ] **Verify sealed item** (`EV-004`): decrypts internally and still reports INTACT (GCM failure would report TAMPERED).
- [ ] **ADMIN delete** (A): typed-confirmation modal; row disappears; `DELETED_EVIDENCE` in ledger; chain still VALID.
- [ ] Viewer sees none of the write buttons (and the server returns 403 if forced).

## 4. Two-File Comparator (the only comparison tool — no Hash Compare exists)
- [ ] Two panels: **BASELINE / SOURCE** and **TARGET / SUSPECT**, each with FILE / PASTED TEXT tabs.
- [ ] **COMPARE NOW** (I/A) returns side-by-side **SHA-256, size (bytes), entropy, MIME** and a green `MATCH` or red `MISMATCH` verdict banner; click digests to copy.
- [ ] **RECORD RESULT TO CUSTODY LOG** requires a reason (≥3 chars) → toast with new ledger event id; `COMPARISON_RESULT` appears in the audit trail with digests, verdict, reason, actor and timestamp (no file bytes stored).
- [ ] Comparing a file against identical pasted text yields `MATCH`; viewer gets 403.

## 5. Custody Audit Trail
- [ ] Ledger table: #, UTC timestamp, colored event pill, actor/role, target, reason (+custodian transitions), `hash`/`prev` links.
- [ ] Filters work: event-type dropdown, actor, target (click any target cell to filter), free text, result limit.
- [ ] **VERIFY AUDIT CHAIN INTEGRITY** → green banner `CHAIN VERIFIED — N events intact` (every `prev_hash → hash` re-derived).
- [ ] Tamper test (optional, proves detection): stop the server, run
      `sqlite3 data/tracevault.db "UPDATE audit SET reason='tampered' WHERE id=3"`,
      restart → verification reports **TAMPERING DETECTED at event #3**, the row is highlighted red, sidebar dot turns red. (Restore or delete the DB afterwards.)
- [ ] SQLite triggers block ledger edits: `sqlite3 data/tracevault.db "DELETE FROM audit"` → error `append-only audit`.

## 6. Local IOC Watchlist
- [ ] Watchlist panel shows counts (hash/IP/domain/keyword) and the full indicator table with severity and source.
- [ ] **USE EICAR SAMPLE** → multiple red hits (EICAR hash, Tor IP, `c2.example`, keywords) with `SUSPICIOUS` badges.
- [ ] Custom scan of a benign text → `✔ NO WATCHLIST MATCHES` summary.
- [ ] Registered evidence that matches the watchlist carries an **IOC** badge in the locker and an `IOC_MATCH` event/alert.

## 7. Security Alerts
- [ ] Feed lists failed logins, lockouts, `UNAUTHORIZED_ACTION_ATTEMPT` (generate one as viewer), IOC hits and tampered verifications with severity bars.
- [ ] Type filter + text filter + **REFRESH** work; chips show per-type counts; bell badge in the header matches the total.
- [ ] Force a viewer write (e.g., `POST /api/cases` while logged in as viewer) → 403 toast **and** a new critical alert appears here.

## 8. Report Export & Verification
- [ ] **GENERATE & DOWNLOAD JSON** (I/A) downloads `tracevault-report-*.json` and shows meta: exported time, signer, HMAC algorithm, key id, digest, event/case/evidence counts, chain state.
- [ ] The report contains cases, evidence metadata (no raw bytes), the full ledger and a `signature` block (HMAC-SHA256).
- [ ] **Signature verification**: re-upload the downloaded file → `✔ SIGNATURE VALID`.
- [ ] Edit any payload value in the file (e.g., `stats.cases_total = 9999`), re-upload → `✘ REJECTED — SIGNATURE MISMATCH`.
- [ ] **PRINTABLE SUMMARY** opens the browser print dialog with a clean white forensic report (stats, cases, evidence, ledger, signature block).
- [ ] Viewer: export button hidden; forced `GET /api/report` → 403 + alert.

## 9. User Management (ADMIN only)
- [ ] Nav item visible only for A; directory lists username, role pill, created date.
- [ ] Create user (password ≥12) → appears in table; log in as that user.
- [ ] Update role/password → toast confirms **sessions revoked**; the changed account's old token now returns 401.
- [ ] Self-modification rejected (`You cannot modify your own account here`).

## 10. RBAC matrix (server-side — curl or browser dev tools)
- [ ] As **V**: `POST /cases`, `POST /evidence`, `POST /evidence/{id}/verify`, `POST /evidence/{id}/transfer`, `POST /compare`, `POST /compare/record`, `GET /report`, `DELETE /cases/{id}`, `DELETE /evidence/{id}`, `POST /users` → **403** + `UNAUTHORIZED_ACTION_ATTEMPT` in the ledger.
- [ ] As **I**: `DELETE /cases/{id}`, `DELETE /evidence/{id}`, `POST /users` → **403** + alert.
- [ ] Unauthenticated or expired token on any protected route → **401**.
- [ ] After every step above: **VERIFY AUDIT CHAIN INTEGRITY still reports VALID** (security events joined the chain atomically).

## 11. Zero-dead-button sweep
Click every control once: all sidebar items, header bell, chain chip, logout,
quick actions, all table buttons, comparator tabs/buttons, audit filters +
verify, IOC buttons, alerts filters, report buttons, user form, modal
close/Escape, copy-on-click hashes. Each produces a visible result (render,
toast, download, or print) — no silent failures, no console errors
(browser dev tools → Console must stay clean).

## 12. Two-Factor Authentication (ADMIN — Security Center)
- [ ] **Security Center** nav item appears only for A (hidden for I/V).
- [ ] *SET UP 2FA* → QR image + manual secret (click = copy) appear; enter a wrong code → red inline error, 2FA stays off.
- [ ] Enter the live code from Google Authenticator/Authy (scan the QR) → **10 backup codes** shown once with COPY / DOWNLOAD .TXT; status turns **✔ TWO-FACTOR ENABLED** with remaining-code count.
- [ ] **EXIT → sign in again** → password step is replaced by the **TWO-FACTOR REQUIRED** step; wrong code → inline error *on the same challenge*; correct code → dashboard (toast “2FA verified”).
- [ ] Sign out, log in with a **backup code** instead → works once; remaining count drops by 1 (Security Center).
- [ ] 5 wrong codes → `TWOFA_LOCKOUT` alert (15 min lockout, HTTP 429).
- [ ] *DISABLE 2FA* asks for password + live code → back to password-only login (demo default).

## 13. Step-up re-authentication & Active Sessions (ADMIN)
- [ ] As **A**: delete a case (or evidence, or save a user) → **STEP-UP RE-AUTHENTICATION** modal appears (403 is intercepted; no data lost).
- [ ] Wrong password (or wrong TOTP when 2FA on) → inline error, action still blocked; correct credentials → modal closes, **original action retries and succeeds** (toast “Step-up verified”).
- [ ] Esc / CANCEL on the step-up modal → action aborted with a toast, session intact.
- [ ] *Security Center → STEP-UP panel* shows current state; **GRANT STEP-UP NOW** opens the same modal manually.
- [ ] *ACTIVE SESSIONS* lists device/user-agent, IP, signed-in, expires (UTC), STEP-UP status, and marks **THIS DEVICE**.
- [ ] **FORCE LOGOUT** on another session (step-up first) → that token returns 401 immediately; `SESSION_FORCE_LOGOUT` in the ledger.
- [ ] A new device/IP login raises a **NEW DEVICE LOGIN** high-severity alert; signing in from many tabs raises **CONCURRENT SESSIONS**.
- [ ] Every `STEP_UP_DENIED` / `TWOFA_*` event shows in **Security Alerts** with the right filter chip.

## 14. Threat Archive
- [ ] **Threat Archive** nav opens a card grid of 10 attacks (Stuxnet → MoveIT) with year + category badges; chain chip stays green.
- [ ] Search (“wannacry”, “lazarus”, “smb”) and **category filter** narrow the grid live; REFRESH reloads.
- [ ] **OPEN DOSSIER** shows actor, vector, sector, how-it-happened, MITRE technique badges, IOC/TTP text, forensic artifacts & lessons, linked cases.
- [ ] As **I/A**: link a case from the dossier (or from the case detail modal → THREAT ARCHIVE LINKS) with a note → toast; reopening the case shows the archetype badge.
- [ ] Unlink from the dossier → badge disappears; `THREAT_LINKED`/`THREAT_UNLINKED` in the audit trail.
- [ ] As **V**: dossier is readable; link controls are hidden.

## 15. Per-case forensic report
- [ ] *Report Export → PER-CASE*: select a case → **GENERATE REPORT (JSON)** downloads `tracevault-case-*.json`; meta panel shows the 64-hex **Report ID**, section counts and signature key.
- [ ] **PRINTABLE HTML / PDF** opens a formatted dark-on-white report (7 sections incl. sign-off lines) — browser print produces a PDF.
- [ ] Same two buttons exist inside the **case detail modal** (GENERATE CASE REPORT / PRINTABLE HTML).
- [ ] Paste the downloaded JSON into **SIGNATURE VERIFICATION** → `✔ VALID — CASE REPORT` with **case ID + integrity status**; edit any field (e.g. title) → `✘ INVALID` (signature mismatch).
- [ ] **OR VERIFY BY REPORT ID**: paste the Report ID → VALID + case ID; unknown/short ID → error toast.
- [ ] **REPORT HISTORY** lists generated reports; VERIFY button re-checks by ID; copy-on-click Report IDs.
- [ ] Report includes the linked threat archetype (after section 14) and per-item IOC hits when present.

## 16. Advanced IOC watchlist
- [ ] *IOC Watchlist* status chips show severity totals (CRITICAL/HIGH/MEDIUM/LOW) + per-type counts + TOTAL/ DISABLED.
- [ ] Filters: type, severity, state (enabled/disabled), source — table and “SHOWING x / y” update live.
- [ ] **ADD INDICATOR** (I/A): pick type/value/label/severity/MITRE → row appears; duplicate value → 409 toast; hash type rejects non-64-hex.
- [ ] **EDIT**: change severity, note, MITRE, toggle enabled → row updates; disabled rows show DISABLED and are excluded from scans.
- [ ] **IMPORT** (JSON or CSV): valid rows added, duplicates skipped, invalid counted — toast shows all three numbers.
- [ ] **JSON / CSV export** downloads the full watchlist (opens/saves without errors).
- [ ] **RE-SCAN ALL EVIDENCE**: toast reports scanned / flagged / new matches / sealed-skipped; new matches raise **IOC MATCH** alerts and badge count ticks; sealed (`ENC`) items are skipped.
- [ ] Deleting an analyst indicator removes it (built-ins warn they return after restart); chain stays VALID after all of the above.
