/* ==========================================================================
   TraceVault v2 — frontend controller
   Every control is wired to the /api backend. Auth uses the HttpOnly cookie
   plus a bearer-token fallback stored in web storage (preview-frame safe).
   ========================================================================== */
"use strict";

/* ------------------------------ helpers ------------------------------ */
const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => Array.from(r.querySelectorAll(s));
const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) =>
  ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const short = (h, n = 12) => (h ? String(h).slice(0, n) + "…" : "—");
const fmtBytes = (b) => {
  b = Number(b) || 0;
  if (b < 1024) return b + " B";
  if (b < 1048576) return (b / 1024).toFixed(1) + " KiB";
  return (b / 1048576).toFixed(2) + " MiB";
};
const fmtTs = (ts) => (ts ? String(ts).replace("T", " ").replace("Z", " UTC") : "—");
const fmtTsShort = (ts) => (ts ? String(ts).slice(5, 19).replace("T", " ") : "—");
const debounce = (fn, ms) => { let t; return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms); }; };
const ROLE_RANK = { VIEWER: 0, INVESTIGATOR: 1, ADMIN: 2 };
const can = (min) => (ROLE_RANK[state.user?.role] ?? -1) >= (ROLE_RANK[min] ?? 99);

const STATUS_BADGE = {
  INTACT: "ok", TAMPERED: "bad", UNVERIFIED: "warn",
  OPEN: "info", UNDER_INVESTIGATION: "warn", CLOSED: "mute",
};
const EVENT_CLASS = {
  CREATED_CASE: "blue", UPDATED_CASE_STATUS: "blue", DELETED_CASE: "red",
  REGISTERED_EVIDENCE: "green", DELETED_EVIDENCE: "red",
  VERIFIED_INTEGRITY: "amber", TRANSFERRED_CUSTODY: "purple",
  COMPARISON_RESULT: "green", EXPORTED_REPORT: "green", EXPORTED_CASE_REPORT: "green",
  UNAUTHORIZED_ACTION_ATTEMPT: "red", FAILED_LOGIN: "red", LOGIN_LOCKOUT: "red",
  IOC_MATCH: "red", MANAGED_USER: "amber",
  SIGNED_IN: "blue", SIGNED_OUT: "blue", VIEWED_RECORD: "mute",
  TWOFA_SETUP: "blue", TWOFA_ENABLED: "green", TWOFA_DISABLED: "amber",
  TWOFA_CHALLENGE: "amber", TWOFA_FAILURE: "red", TWOFA_LOCKOUT: "red",
  TWOFA_BACKUP_USED: "amber", STEP_UP_GRANTED: "green", STEP_UP_DENIED: "red",
  LOGIN_NEW_DEVICE: "amber", CONCURRENT_SESSION_ALERT: "red",
  SESSION_FORCE_LOGOUT: "red", IOC_CREATED: "blue", IOC_UPDATED: "amber",
  IOC_DELETED: "red", IOC_IMPORT: "blue", IOC_RESCAN: "green",
  THREAT_LINKED: "purple", THREAT_UNLINKED: "mute",
};
const ACTION_LABEL = {
  CREATED_CASE: "CASE CREATED", UPDATED_CASE_STATUS: "STATUS CHANGED", DELETED_CASE: "CASE DELETED",
  REGISTERED_EVIDENCE: "EVIDENCE REGISTERED", DELETED_EVIDENCE: "EVIDENCE DELETED",
  VERIFIED_INTEGRITY: "INTEGRITY CHECK", TRANSFERRED_CUSTODY: "CUSTODY TRANSFER",
  COMPARISON_RESULT: "COMPARISON RECORDED", EXPORTED_REPORT: "REPORT EXPORTED",
  EXPORTED_CASE_REPORT: "CASE REPORT EXPORTED",
  UNAUTHORIZED_ACTION_ATTEMPT: "UNAUTHORIZED ACTION", FAILED_LOGIN: "FAILED LOGIN",
  LOGIN_LOCKOUT: "ACCOUNT LOCKOUT", IOC_MATCH: "IOC MATCH", MANAGED_USER: "USER MANAGED",
  SIGNED_IN: "SIGNED IN", SIGNED_OUT: "SIGNED OUT", VIEWED_RECORD: "RECORD VIEWED",
  TWOFA_SETUP: "2FA SETUP", TWOFA_ENABLED: "2FA ENABLED", TWOFA_DISABLED: "2FA DISABLED",
  TWOFA_CHALLENGE: "2FA CHALLENGE", TWOFA_FAILURE: "2FA FAILED", TWOFA_LOCKOUT: "2FA LOCKOUT",
  TWOFA_BACKUP_USED: "2FA BACKUP CODE", STEP_UP_GRANTED: "STEP-UP GRANTED",
  STEP_UP_DENIED: "STEP-UP DENIED", LOGIN_NEW_DEVICE: "NEW DEVICE LOGIN",
  CONCURRENT_SESSION_ALERT: "CONCURRENT SESSIONS", SESSION_FORCE_LOGOUT: "FORCE LOGOUT",
  IOC_CREATED: "IOC ADDED", IOC_UPDATED: "IOC UPDATED", IOC_DELETED: "IOC REMOVED",
  IOC_IMPORT: "IOC BULK IMPORT", IOC_RESCAN: "IOC RE-SCAN",
  THREAT_LINKED: "THREAT LINKED", THREAT_UNLINKED: "THREAT UNLINKED",
};

/* ------------------------------ token store --------------------------- */
const store = (() => {
  let mem = null;
  const ls = () => { try { localStorage.setItem("__tv_probe", "1"); localStorage.removeItem("__tv_probe"); return localStorage; } catch { return null; } };
  const ss = () => { try { sessionStorage.setItem("__tv_probe", "1"); sessionStorage.removeItem("__tv_probe"); return sessionStorage; } catch { return null; } };
  return {
    get() { const s = ls() || ss(); return (s && s.getItem("tv_token")) || mem; },
    set(t) { mem = t; const s = ls() || ss(); if (s) s.setItem("tv_token", t); },
    clear() { mem = null; try { localStorage.removeItem("tv_token"); sessionStorage.removeItem("tv_token"); } catch {} },
  };
})();

const state = {
  user: null, view: "overview", lastReport: null, lastCompare: null,
  baselineMode: "file", targetMode: "file", repFile: null,
  pending2fa: null, caseOptionsCache: null,
  timers: { clock: null, overview: null, badge: null },
};

/* ------------------------------ toasts ------------------------------- */
function toast(msg, type = "info", title = "") {
  const el = document.createElement("div");
  el.className = `toast ${type}`;
  const t = title || ({ success: "SUCCESS", error: "ERROR", warn: "WARNING", info: "NOTICE" })[type];
  el.innerHTML = `<div><b>${esc(t)}</b>${esc(msg)}</div><button class="x">✕</button>`;
  el.querySelector(".x").onclick = () => el.remove();
  $("#toasts").appendChild(el);
  setTimeout(() => el.remove(), type === "error" ? 7000 : 4500);
}

/* ------------------------------ api ---------------------------------- */
const NO_SESSION_401 = ["/login", "/login/2fa", "/auth/step-up", "/auth/2fa"];
let stepUpPromise = null;   // one step-up modal at a time

async function api(path, { method = "GET", body, form, headers = {}, _retried = false } = {}) {
  const h = { ...headers };
  const token = store.get();
  if (token) h["Authorization"] = "Bearer " + token;
  let payload;
  if (form) payload = form;
  else if (body !== undefined) { h["Content-Type"] = "application/json"; payload = JSON.stringify(body); }
  let res;
  try {
    res = await fetch("/api" + path, { method, headers: h, body: payload, credentials: "include" });
  } catch {
    throw new Error("Cannot reach the TraceVault server — is it running on port 8081?");
  }
  let data = null;
  const ct = res.headers.get("content-type") || "";
  if (ct.includes("application/json")) { try { data = await res.json(); } catch {} }
  if (res.status === 401) {
    const msg = data?.error || "Session expired — sign in again";
    if (NO_SESSION_401.some((p) => path.startsWith(p)) || !store.get()) {
      const err = new Error(msg); err.status = 401; throw err;
    }
    sessionLost(msg);
    throw new Error(msg);
  }
  if (res.status === 403 && data?.error && String(data.error).includes("STEP-UP") && !_retried) {
    // Zero-trust gate: prompt password + TOTP, then retry the original request once.
    const ok = await promptStepUp(data.error);
    if (ok) return api(path, { method, body, form, headers, _retried: true });
    const err = new Error("Step-up verification required for this action");
    err.status = 403; err.stepUp = true; throw err;
  }
  if (!res.ok) {
    const err = new Error(data?.error || data?.detail || `Request failed (HTTP ${res.status})`);
    err.status = res.status;
    throw err;
  }
  return data;
}

function sessionLost(msg) {
  store.clear();
  state.user = null;
  $("#app-view").classList.add("hidden");
  $("#login-view").classList.remove("hidden");
  toast(msg, "warn", "SESSION");
}

/* ------------------------------ auth --------------------------------- */
function showLoginStep(step) {
  $("#login-step-pass").classList.toggle("hidden", step !== "pass");
  $("#login-step-2fa").classList.toggle("hidden", step !== "2fa");
  $("#login-error").classList.add("hidden");
  $("#login-2fa-error").classList.add("hidden");
}

async function doLogin(username, password) {
  const btn = $("#login-btn");
  $("#login-error").classList.add("hidden");
  if (!username || !password) {
    const box = $("#login-error");
    box.textContent = "Username and password are required";
    box.classList.remove("hidden");
    return;
  }
  btn.disabled = true; btn.textContent = "AUTHENTICATING…";
  try {
    const data = await api("/login", { method: "POST", body: { username, password } });
    if (data.requires_2fa) {
      state.pending2fa = { token: data.pending_token, username };
      showLoginStep("2fa");
      setTimeout(() => $("#login-2fa-code")?.focus(), 60);
      toast(data.message || "Two-factor code required", "warn", "2FA REQUIRED");
      return;
    }
    store.set(data.token);
    await enterApp({ username: data.username, role: data.role });
    toast(`Welcome, ${data.username} — session valid ${data.ttl_hours}h`, "success", "SIGNED IN");
  } catch (e) {
    const box = $("#login-error");
    box.textContent = e.message; box.classList.remove("hidden");
    toast(e.message, "error", "SIGN-IN FAILED");
  } finally {
    btn.disabled = false; btn.textContent = "SIGN IN";
  }
}

async function doLogin2fa(code) {
  const btn = $("#login-2fa-btn");
  $("#login-2fa-error").classList.add("hidden");
  if (!code || code.length < 4) {
    const box = $("#login-2fa-error");
    box.textContent = "Enter the 6-digit authenticator code (or a backup code)";
    box.classList.remove("hidden");
    $("#login-2fa-code")?.focus();
    return;
  }
  btn.disabled = true; btn.textContent = "VERIFYING…";
  try {
    const d = await api("/login/2fa", {
      method: "POST",
      body: { pending_token: state.pending2fa?.token || "", code },
    });
    store.set(d.token);
    state.pending2fa = null;
    showLoginStep("pass");
    await enterApp({ username: d.username, role: d.role });
    toast(`Welcome, ${d.username} — 2FA verified`, "success", "SIGNED IN");
  } catch (e) {
    const box = $("#login-2fa-error");
    box.textContent = e.message; box.classList.remove("hidden");
    toast(e.message, "error", "2FA FAILED");
    $("#login-2fa-code")?.select();
  } finally {
    btn.disabled = false; btn.textContent = "VERIFY & SIGN IN";
  }
}

async function restoreSession() {
  if (!store.get()) return false;
  try {
    const me = await api("/me");
    await enterApp({ username: me.username, role: me.role });
    return true;
  } catch { return false; }
}

async function enterApp(user) {
  state.user = user;
  $("#login-view").classList.add("hidden");
  $("#app-view").classList.remove("hidden");
  $("#user-name").textContent = user.username;
  $("#user-role").textContent = user.role;
  $("#user-avatar").textContent = (user.username[0] || "?").toUpperCase();
  api("/auth/2fa/status").then((s) => { if (state.user) state.user.twofa = s.enabled; }).catch(() => {});
  applyRoleGating();
  startTimers();
  await showView("overview");
}

async function doLogout() {
  try { await api("/logout", { method: "POST" }); } catch {}
  store.clear();
  state.user = null;
  stopTimers();
  $("#app-view").classList.add("hidden");
  $("#login-view").classList.remove("hidden");
  toast("Session revoked — signed out", "info", "SIGN OUT");
}

function applyRoleGating() {
  $$("[data-role-min]").forEach((el) => {
    el.classList.toggle("hidden", !can(el.dataset.roleMin));
  });
  $("#nav-users").classList.toggle("hidden", !can("ADMIN"));
}

/* ------------------------------ timers -------------------------------- */
function startTimers() {
  stopTimers();
  const tick = () => { $("#utc-clock").textContent = new Date().toISOString().slice(11, 19) + " UTC"; };
  tick();
  state.timers.clock = setInterval(tick, 1000);
  state.timers.overview = setInterval(() => { if (state.view === "overview") loadOverview(true); }, 8000);
  state.timers.badge = setInterval(refreshBadge, 30000);
  refreshBadge();
}
function stopTimers() {
  Object.values(state.timers).forEach(clearInterval);
  state.timers = { clock: null, overview: null, badge: null };
}
async function refreshBadge() {
  try {
    const d = await api("/alerts?limit=1");
    setBadge(d.total);
  } catch {}
}
function setBadge(n) {
  const b = $("#bell-badge"), nb = $("#nav-alert-badge");
  [b, nb].forEach((el) => {
    el.classList.toggle("hidden", !n);
    if (n) el.textContent = n > 99 ? "99+" : n;
  });
}

/* ------------------------------ view router --------------------------- */
const VIEW_META = {
  overview: ["Command Overview", "Live laboratory status // auto-refresh 8s"],
  cases: ["Case Registry", "Create · search · transition · admin delete"],
  evidence: ["Evidence Locker", "Register · metadata · SHA-256 · entropy · AES-GCM · verify · transfer"],
  comparator: ["Two-File Comparator", "Baseline/Source vs Target/Suspect — digests, entropy, verdict"],
  audit: ["Custody Audit Trail", "Append-only hash-chained ledger prev_hash → hash"],
  ioc: ["IOC Watchlist", "Categorized indicators · severity · MITRE · CRUD · import/export · re-scan"],
  threats: ["Threat Archive", "Major attacks — TTPs · IOCs · MITRE ATT&CK · case archetypes"],
  alerts: ["Security Alerts", "Failed logins · 2FA · new devices · RBAC · tampering · IOC hits"],
  report: ["Report Export", "Per-case NIST/ISO-style reports · HMAC-SHA256 signed · verify by ID"],
  users: ["User Management", "ADMIN — accounts, roles, session revocation"],
  security: ["Security Center", "ADMIN — TOTP 2FA · step-up · active sessions & force logout"],
};

async function showView(name) {
  if ((name === "users" || name === "security") && !can("ADMIN")) { toast("This view requires ADMIN", "error", "403"); return; }
  state.view = name;
  $$(".view").forEach((v) => v.classList.add("hidden"));
  $("#view-" + name).classList.remove("hidden");
  $$(".nav-item").forEach((n) => n.classList.toggle("active", n.dataset.view === name));
  const [t, s] = VIEW_META[name];
  $("#view-title").textContent = t;
  $("#view-sub").textContent = s;
  $("#live-chip").style.visibility = name === "overview" ? "visible" : "hidden";
  try {
    await ({
      overview: loadOverview, cases: loadCases, evidence: loadEvidence,
      audit: loadAudit, ioc: loadIoc, alerts: loadAlerts,
      report: loadReportView, users: loadUsers, comparator: () => {},
      threats: loadThreats, security: loadSecurity,
    }[name] || (() => {}))();
  } catch (e) { toast(e.message, "error"); }
}

/* ------------------------------ overview ------------------------------ */
async function loadOverview(silent = false) {
  const d = await api("/overview");
  const s = d.stats;
  $("#st-cases").textContent = s.cases_total;
  $("#st-cases-sub").textContent = `${s.cases_open} open · ${s.cases_investigating} investigating · ${s.cases_closed} closed`;
  $("#st-evidence").textContent = s.evidence_total;
  $("#st-evidence-sub").textContent = `${s.unverified} unverified · ${s.ioc_flagged} IOC-flagged · ${s.encrypted_count} sealed`;
  $("#st-intact").textContent = s.intact;
  $("#st-tampered").textContent = s.tampered;
  $("#st-transfers").textContent = s.transfers;
  $("#st-alerts").textContent = s.security_alerts;
  const cv = $("#st-chain"), cs = $("#st-chain-sub");
  cv.textContent = d.chain_valid ? "✔ VALID" : "✘ TAMPERED";
  cv.className = "chain-verdict " + (d.chain_valid ? "ok" : "bad");
  cs.textContent = `${d.chain_checked} hash-chained events verified`;
  setChainChip(d.chain_valid, d.chain_checked);

  $("#ov-recent").innerHTML = d.recent.length ? d.recent.map((e) => `
    <li><span class="ts">${esc(fmtTsShort(e.ts))}</span>
      <span class="ev-action">${esc(ACTION_LABEL[e.action] || e.action)}</span>
      <span class="ev-target">${esc(e.target)}</span>
      <span class="ev-reason">${esc(e.reason)}</span></li>`).join("")
    : `<li class="empty">NO ACTIVITY RECORDED</li>`;

  $("#ov-alerts").innerHTML = d.alerts.length ? d.alerts.map((a) => `
    <li class="sev-${esc(a.severity)}"><span class="ts">${esc(fmtTsShort(a.ts))}</span>
      <span class="ev-action">${esc(a.label)}</span>
      <span class="ev-target">${esc(a.target)}</span>
      <span class="ev-reason">${esc(a.reason)}</span></li>`).join("")
    : `<li class="empty">NO SECURITY ALERTS — ALL CLEAR</li>`;
  setBadge(s.security_alerts);

  $("#ov-cases tbody").innerHTML = d.recent_cases.length ? d.recent_cases.map((c) => `
    <tr><td><span class="mono-id" data-case="${esc(c.id)}">${esc(c.id)}</span></td>
      <td class="t-title">${esc(c.title)}</td><td>${esc(c.incident)}</td>
      <td>${statusBadge(c.status)}</td><td>${esc(c.lead)}</td>
      <td>${esc(fmtTsShort(c.created))}</td></tr>`).join("")
    : `<tr><td colspan="6" class="empty">NO CASES REGISTERED</td></tr>`;
  $$("#ov-cases .mono-id").forEach((el) => el.onclick = () => openCaseDetail(el.dataset.case));
}

function setChainChip(valid, checked) {
  $("#chain-dot").className = "chain-dot " + (valid ? "ok" : "bad");
  $("#chain-text").textContent = valid
    ? `CHAIN VALID · ${checked ?? "?"} EVT` : "CHAIN BROKEN!";
}

const statusBadge = (s) => `<span class="badge ${STATUS_BADGE[s] || "mute"}">${esc(String(s).replace("_", " "))}</span>`;

/* ------------------------------ cases --------------------------------- */
async function loadCases() {
  const q = $("#case-search").value.trim();
  const st = $("#case-status-filter").value;
  const d = await api(`/cases?q=${encodeURIComponent(q)}&status=${encodeURIComponent(st)}`);
  const tbody = $("#cases-table tbody");
  tbody.innerHTML = d.cases.length ? d.cases.map((c) => `
    <tr data-id="${esc(c.id)}">
      <td><span class="mono-id">${esc(c.id)}</span></td>
      <td class="t-title">${esc(c.title)}</td>
      <td>${esc(c.incident)}</td>
      <td>${statusBadge(c.status)}</td>
      <td>${esc(c.lead)}</td>
      <td>${esc(fmtTsShort(c.created))}</td>
      <td class="act">
        <button class="btn ghost sm" data-act="view">VIEW</button>
        ${can("INVESTIGATOR") ? `<button class="btn ghost sm" data-act="status" title="Advance status">⟳ STATUS</button>` : ""}
        ${can("ADMIN") ? `<button class="btn danger sm" data-act="del"><svg><use href="#ic-trash"></use></svg></button>` : ""}
      </td></tr>`).join("")
    : `<tr><td colspan="7" class="empty">NO CASES MATCH YOUR FILTER</td></tr>`;
  $("#cases-count").textContent = `${d.total} CASE(S) // FILTER: ${st || "ALL"}${q ? ` // Q: "${q}"` : ""}`;

  tbody.onclick = (ev) => {
    const btn = ev.target.closest("[data-act]");
    const id = ev.target.closest("tr")?.dataset.id;
    if (!btn || !id) {
      const mono = ev.target.closest(".mono-id");
      if (mono) openCaseDetail(mono.closest("tr").dataset.id);
      return;
    }
    if (btn.dataset.act === "view") openCaseDetail(id);
    if (btn.dataset.act === "status") cycleCaseStatus(id);
    if (btn.dataset.act === "del") openCaseDelete(id);
  };
}

const NEXT_STATUS = { OPEN: "UNDER_INVESTIGATION", UNDER_INVESTIGATION: "CLOSED", CLOSED: "OPEN" };
async function cycleCaseStatus(id) {
  const cur = $("#cases-table tr[data-id='" + id + "'] .badge")?.textContent.trim().replace(" ", "_") || "OPEN";
  const map = { "OPEN": "OPEN", "UNDER INVESTIGATION": "UNDER_INVESTIGATION", "CLOSED": "CLOSED" };
  const next = NEXT_STATUS[map[cur] || "OPEN"];
  try {
    await api(`/cases/${encodeURIComponent(id)}/status`, { method: "PATCH", body: { status: next } });
    toast(`${id} → ${next.replace("_", " ")}`, "success", "STATUS UPDATED");
    loadCases();
  } catch (e) { toast(e.message, "error"); }
}

function openCaseCreate() {
  openModal("CREATE NEW CASE", `
    <form id="case-create-form">
      <label class="field"><span class="field-label">CASE TITLE *</span>
        <input id="cc-title" maxlength="120" required placeholder="e.g., Ransomware Attempt on Lab Server"></label>
      <div class="modal-grid">
        <label class="field"><span class="field-label">INCIDENT TYPE *</span>
          <input id="cc-incident" maxlength="80" required placeholder="e.g., Malware Investigation"></label>
        <label class="field"><span class="field-label">STATUS</span>
          <select id="cc-status" class="select" style="width:100%">
            <option>OPEN</option><option>UNDER_INVESTIGATION</option><option>CLOSED</option></select></label>
        <label class="field"><span class="field-label">LEAD INVESTIGATOR *</span>
          <input id="cc-lead" maxlength="100" required placeholder="e.g., Maya Chen"></label>
      </div>
      <label class="field"><span class="field-label">SUMMARY</span>
        <textarea id="cc-summary" rows="4" maxlength="2000" placeholder="Scope, objectives, handling notes…"></textarea></label>
      <div class="row-actions" style="padding:0">
        <button class="btn primary" type="submit"><svg><use href="#ic-check"></use></svg>CREATE CASE</button>
        <button class="btn ghost" type="button" data-close>CANCEL</button>
      </div>
    </form>`);
  $("#case-create-form").onsubmit = async (e) => {
    e.preventDefault();
    try {
      const d = await api("/cases", {
        method: "POST",
        body: {
          title: $("#cc-title").value.trim(), incident: $("#cc-incident").value.trim(),
          status: $("#cc-status").value, lead: $("#cc-lead").value.trim(),
          summary: $("#cc-summary").value.trim(),
        },
      });
      closeModal();
      toast(`Case ${d.id} created`, "success", "CASE REGISTERED");
      loadCases();
    } catch (err) { toast(err.message, "error"); }
  };
}

async function openCaseDetail(id) {
  try {
    const c = await api(`/cases/${encodeURIComponent(id)}`);
    const evRows = c.evidence.length ? c.evidence.map((e) => `
      <tr><td><span class="mono-id" data-ev="${esc(e.id)}">${esc(e.id)}</span></td>
        <td>${esc(e.name)}</td><td>${statusBadge(e.status)}</td>
        <td>${fmtBytes(e.bytes)}</td><td>${e.entropy}</td>
        <td>${e.encrypted ? '<span class="badge purple">SEALED</span>' : ""}${e.ioc_flag ? ' <span class="badge bad">IOC</span>' : ""}</td></tr>`).join("")
      : `<tr><td colspan="6" class="empty">NO EVIDENCE IN THIS CASE</td></tr>`;
    openModal(`CASE ${esc(c.id)}`, `
      <div class="modal-grid">
        <div class="mkv"><b>TITLE</b><span>${esc(c.title)}</span></div>
        <div class="mkv"><b>INCIDENT TYPE</b><span>${esc(c.incident)}</span></div>
        <div class="mkv"><b>STATUS</b><span>${statusBadge(c.status)}</span></div>
        <div class="mkv"><b>LEAD</b><span>${esc(c.lead)}</span></div>
        <div class="mkv"><b>OPENED (UTC)</b><span>${esc(fmtTs(c.created))}</span></div>
        <div class="mkv"><b>LINKED EVIDENCE</b><span>${c.evidence.length} item(s)</span></div>
      </div>
      <div class="mkv"><b>SUMMARY</b><span>${esc(c.summary)}</span></div>
      <div class="modal-section"><h4>LINKED EVIDENCE</h4>
        <div class="table-wrap"><table class="table">
          <thead><tr><th>ID</th><th>NAME</th><th>STATE</th><th>SIZE</th><th>ENTROPY</th><th>FLAGS</th></tr></thead>
          <tbody>${evRows}</tbody></table></div>
      </div>
      <div class="modal-section"><h4>THREAT ARCHIVE LINKS (${(c.threats || []).length})</h4>
        ${(c.threats || []).length ? `<div class="mitre-row">${c.threats.map((t) =>
          `<span class="badge purple" title="${esc(t.note || "")}">${esc(t.name)} (${esc(t.year)})${t.note ? ` — ${esc(t.note)}` : ""}</span>`).join(" ")}</div>`
          : `<p class="hint">No attack archetype linked yet — open the Threat Archive to link one (Similar TTPs to WannaCry, Log4Shell, …).</p>`}
        ${can("INVESTIGATOR") ? `
        <div class="transfer-row" style="margin-top:8px">
          <label class="field grow"><span class="field-label">LINK ATTACK ARCHETYPE</span>
            <select id="cd-threat" class="select" style="width:100%">
              ${(threatCache.length ? threatCache : (await (async () => { try { const d = await api("/threats"); threatCache = d.threats; return d.threats; } catch { return []; } })()))
                .map((t) => `<option value="${esc(t.id)}">${esc(t.name)} (${esc(t.year)}) — ${esc(t.category)}</option>`).join("")}
            </select></label>
          <label class="field grow"><span class="field-label">NOTE</span>
            <input id="cd-threat-note" maxlength="200" placeholder="e.g., Similar TTPs to WannaCry"></label>
          <button class="btn" id="cd-threat-link"><svg><use href="#ic-plus"></use></svg>LINK</button>
        </div>` : ""}
      </div>
      <div class="row-actions" style="padding:14px 0 0">
        ${can("INVESTIGATOR") ? `<button class="btn primary" id="cd-register"><svg><use href="#ic-plus"></use></svg>REGISTER EVIDENCE IN THIS CASE</button>` : ""}
        ${can("INVESTIGATOR") ? `<button class="btn" id="cd-report"><svg><use href="#ic-file"></use></svg>GENERATE CASE REPORT</button>` : ""}
        ${can("INVESTIGATOR") ? `<button class="btn ghost" id="cd-report-html"><svg><use href="#ic-print"></use></svg>PRINTABLE HTML</button>` : ""}
        <button class="btn ghost" data-close>CLOSE</button>
      </div>`);
    $$("#modal-body .mono-id[data-ev]").forEach((el) => el.onclick = () => openEvidenceDetail(el.dataset.ev));
    $("#cd-register")?.addEventListener("click", () => openEvidenceRegister(c.id));
    $("#cd-report")?.addEventListener("click", async (ev) => {
      ev.target.disabled = true;
      try { await generateCaseReport(c.id); } catch (e) { toast(e.message, "error"); }
      ev.target.disabled = false;
    });
    $("#cd-report-html")?.addEventListener("click", () => openCaseReportHtml(c.id));
    $("#cd-threat-link")?.addEventListener("click", async () => {
      const tid = $("#cd-threat").value;
      if (!tid) { toast("No threat selected", "warn"); return; }
      try {
        await api(`/cases/${encodeURIComponent(c.id)}/threats`, {
          method: "POST", body: { threat_id: tid, note: $("#cd-threat-note").value.trim() },
        });
        toast(`${c.id} linked to attack archetype`, "success", "THREAT LINKED");
        openCaseDetail(c.id);
      } catch (e) { toast(e.message, "error"); }
    });
  } catch (e) { toast(e.message, "error"); }
}

function openCaseDelete(id) {
  openModal("⚠ DELETE CASE — ADMIN ONLY", `
    <p class="hint" style="margin:0 0 12px">This transactionally removes <b>${esc(id)}</b> and all evidence items linked to it from the registry.
    The append-only audit ledger preserves the full history of both.</p>
    <div class="mkv"><b>TYPE THE CASE ID TO CONFIRM</b>
      <input id="del-confirm" class="confirm-input" placeholder="${esc(id)}" autocomplete="off"></div>
    <div class="row-actions" style="padding:14px 0 0">
      <button class="btn danger" id="del-go" disabled><svg><use href="#ic-trash"></use></svg>DELETE CASE PERMANENTLY</button>
      <button class="btn ghost" data-close>CANCEL</button>
    </div>`);
  const inp = $("#del-confirm"), go = $("#del-go");
  inp.oninput = () => { go.disabled = inp.value.trim() !== id; };
  go.onclick = async () => {
    try {
      const d = await api(`/cases/${encodeURIComponent(id)}`, { method: "DELETE" });
      closeModal();
      toast(`${id} removed (${d.evidence_removed} evidence item(s)) — audit history preserved`, "success", "CASE DELETED");
      loadCases();
    } catch (e) { toast(e.message, "error"); }
  };
}

/* ------------------------------ evidence ------------------------------ */
async function loadEvidence() {
  const q = $("#ev-search").value.trim();
  const st = $("#ev-status-filter").value;
  const ioc = $("#ev-ioc-filter").value;
  const d = await api(`/evidence?q=${encodeURIComponent(q)}&status=${encodeURIComponent(st)}&ioc=${encodeURIComponent(ioc)}`);
  const tbody = $("#ev-table tbody");
  tbody.innerHTML = d.evidence.length ? d.evidence.map((e) => `
    <tr data-id="${esc(e.id)}">
      <td><span class="mono-id">${esc(e.id)}</span></td>
      <td><div class="t-title">${esc(e.name)}</div><div class="t-sub">${esc(e.case_id)}${e.case_title ? " · " + esc(e.case_title) : ""} · ${esc(e.mime)}</div></td>
      <td>${statusBadge(e.status)}</td>
      <td>${fmtBytes(e.bytes)}</td>
      <td>${Number(e.entropy).toFixed(2)}</td>
      <td><span class="hash-cell" data-copy="${esc(e.baseline)}" title="Click to copy">${short(e.baseline, 16)}</span></td>
      <td>${e.encrypted ? '<span class="badge purple" title="AES-256-GCM sealed">ENC</span>' : ""}${e.ioc_flag ? ' <span class="badge bad" title="IOC watchlist hit">IOC</span>' : ""}</td>
      <td>${esc(e.custodian)}</td>
      <td class="act">
        <button class="btn ghost sm" data-act="open">OPEN</button>
        ${can("INVESTIGATOR") ? `<button class="btn ghost sm" data-act="verify">VERIFY</button>` : ""}
        ${can("ADMIN") ? `<button class="btn danger sm" data-act="del" title="Delete"><svg><use href="#ic-trash"></use></svg></button>` : ""}
      </td></tr>`).join("")
    : `<tr><td colspan="9" class="empty">NO EVIDENCE MATCHES YOUR FILTER</td></tr>`;
  $("#ev-count").textContent = `${d.total} ITEM(S) // SHA-256 BASELINES SHOWN TRUNCATED — CLICK TO COPY`;

  tbody.onclick = async (ev) => {
    const copy = ev.target.closest(".hash-cell[data-copy]");
    if (copy) {
      try { await navigator.clipboard.writeText(copy.dataset.copy); toast("SHA-256 copied: " + short(copy.dataset.copy, 24), "success", "CLIPBOARD"); }
      catch { toast("Copy failed — select manually", "warn"); }
      return;
    }
    const btn = ev.target.closest("[data-act]");
    const id = ev.target.closest("tr")?.dataset.id;
    if (!btn || !id) return;
    if (btn.dataset.act === "open") openEvidenceDetail(id);
    if (btn.dataset.act === "verify") quickVerify(id, btn);
    if (btn.dataset.act === "del") openEvidenceDelete(id);
  };
}

async function quickVerify(id, btn) {
  btn.disabled = true;
  try {
    const d = await api(`/evidence/${encodeURIComponent(id)}/verify`, { method: "POST" });
    const ok = d.status === "INTACT";
    toast(`${id}: ${d.status} — observed ${short(d.observed, 16)}`, ok ? "success" : "error", "INTEGRITY CHECK");
    if (!ok) refreshBadge();
    loadEvidence();
  } catch (e) { toast(e.message, "error"); btn.disabled = false; }
}

async function openEvidenceRegister(presetCaseId) {
  try { const d = await api("/cases"); state.caseOptionsCache = d.cases; } catch {}
  const caseOpts = state.caseOptionsCache || [];
  openModal("REGISTER EVIDENCE", `
    <form id="ev-reg-form">
      <div class="modal-grid">
        <label class="field"><span class="field-label">CASE *</span>
          <select id="er-case" class="select" style="width:100%" required>
            ${caseOpts.length ? caseOpts.map((c) =>
              `<option value="${esc(c.id)}" ${c.id === presetCaseId ? "selected" : ""}>${esc(c.id)} — ${esc(c.title)}</option>`).join("")
              : `<option value="">NO CASES — CREATE ONE FIRST</option>`}
          </select></label>
        <label class="field"><span class="field-label">EVIDENCE NAME *</span>
          <input id="er-name" maxlength="200" placeholder="e.g., memory_dump.raw (defaults to filename)"></label>
        <label class="field"><span class="field-label">CLASSIFICATION</span>
          <input id="er-kind" maxlength="80" value="Artifact" placeholder="e.g., Disk Image"></label>
        <label class="field"><span class="field-label">CUSTODIAN *</span>
          <input id="er-custodian" maxlength="100" required placeholder="e.g., Maya Chen"></label>
      </div>
      <div class="mode-tabs" style="padding:0 0 10px">
        <button type="button" class="mode-tab active" id="er-tab-file">FILE UPLOAD</button>
        <button type="button" class="mode-tab" id="er-tab-text">TEXT PAYLOAD</button>
      </div>
      <div id="er-file-pane">
        <label class="drop"><input type="file" id="er-file"><svg><use href="#ic-file"></use></svg><span id="er-file-label">Select evidence file (max 10 MiB)…</span></label>
      </div>
      <div id="er-text-pane" class="hidden" style="margin-top:4px">
        <textarea id="er-text" rows="6" placeholder="Paste log lines, headers, notes…"></textarea>
      </div>
      <label class="field" style="margin-top:13px"><span class="field-label">DESCRIPTION</span>
        <input id="er-desc" maxlength="2000" placeholder="Optional acquisition context"></label>
      <label class="field" style="display:flex;gap:9px;align-items:center;cursor:pointer">
        <input type="checkbox" id="er-encrypt" style="width:auto">
        <span style="font-size:12px">🔒 Seal at rest with <b>AES-256-GCM</b> (key from server env <code>EVIDENCE_AES_KEY</code>)</span>
      </label>
      <div class="row-actions" style="padding:2px 0 0">
        <button class="btn primary" type="submit" ${caseOpts.length ? "" : "disabled"}><svg><use href="#ic-check"></use></svg>REGISTER &amp; COMPUTE SHA-256</button>
        <button class="btn ghost" type="button" data-close>CANCEL</button>
      </div>
      <p class="hint" style="padding:10px 0 0">Server extracts size, MIME type, SHA-256 baseline and Shannon entropy, then scans the content against the local IOC watchlist.</p>
    </form>`);

  let mode = "file";
  const setMode = (m) => {
    mode = m;
    $("#er-tab-file").classList.toggle("active", m === "file");
    $("#er-tab-text").classList.toggle("active", m === "text");
    $("#er-file-pane").classList.toggle("hidden", m !== "file");
    $("#er-text-pane").classList.toggle("hidden", m !== "text");
  };
  $("#er-tab-file").onclick = () => setMode("file");
  $("#er-tab-text").onclick = () => setMode("text");
  $("#er-file").onchange = (e) => {
    const f = e.target.files[0];
    $("#er-file-label").textContent = f ? `${f.name} — ${fmtBytes(f.size)}` : "Select evidence file (max 10 MiB)…";
    if (f && !$("#er-name").value) $("#er-name").value = f.name;
  };
  $("#ev-reg-form").onsubmit = async (e) => {
    e.preventDefault();
    const fd = new FormData();
    fd.append("case_id", $("#er-case").value);
    fd.append("name", $("#er-name").value.trim());
    fd.append("kind", $("#er-kind").value.trim() || "Artifact");
    fd.append("custodian", $("#er-custodian").value.trim());
    fd.append("description", $("#er-desc").value.trim());
    fd.append("encrypt", $("#er-encrypt").checked ? "1" : "0");
    if (mode === "file") {
      const f = $("#er-file").files[0];
      if (!f) { toast("Select a file or switch to text payload", "warn"); return; }
      fd.append("file", f, f.name);
    } else {
      const t = $("#er-text").value;
      if (!t.trim()) { toast("Paste a text payload or switch to file upload", "warn"); return; }
      fd.append("payload", t);
    }
    try {
      const d = await api("/evidence", { method: "POST", form: fd });
      closeModal();
      let msg = `${d.id} registered — SHA-256 ${short(d.baseline, 20)} · entropy ${d.entropy}`;
      if (d.encrypted) msg += " · SEALED";
      if (d.ioc_flag) { msg += " · ⚠ IOC MATCH"; toast(msg, "warn", "IOC FLAGGED"); }
      else toast(msg, "success", "EVIDENCE REGISTERED");
      loadEvidence();
      refreshBadge();
    } catch (err) { toast(err.message, "error"); }
  };
}

async function openEvidenceDetail(id) {
  try {
    const [e, tl] = await Promise.all([
      api(`/evidence/${encodeURIComponent(id)}`),
      api(`/evidence/${encodeURIComponent(id)}/timeline`),
    ]);
    const iocHtml = e.ioc_matches?.length ? `
      <div class="modal-section"><h4>⚠ IOC WATCHLIST MATCHES</h4>
        <ul class="hit-list">${e.ioc_matches.map((m) => `
          <li><span class="hit-icon ${esc(m.severity)}">!</span>
            <div class="hit-main"><b>${esc(m.label)}</b>
              <span class="hit-val">${esc(m.value)}</span>
              <span class="hit-meta">${esc(m.type).toUpperCase()} · severity ${esc(m.severity)} · ${esc(m.source)}</span>
            </div></li>`).join("")}</ul></div>` : "";

    const tlHtml = tl.events.length ? tl.events.map((ev) => {
      const cls = ev.action === "TRANSFERRED_CUSTODY" ? "tr" : ev.action === "VERIFIED_INTEGRITY" ? "vf" : "";
      let extra = esc(ev.reason);
      if (ev.action === "TRANSFERRED_CUSTODY")
        extra = `${esc(ev.previous_custodian)} → <b style="color:var(--accent)">${esc(ev.new_custodian)}</b> — ${esc(ev.reason)}`;
      return `<li class="${cls}">
        <div class="tl-head"><b>${esc(ACTION_LABEL[ev.action] || ev.action)}</b>
          <span class="badge mute">${esc(ev.ts)}</span>
          <span style="color:var(--muted);font-size:11px">by ${esc(ev.actor)} (${esc(ev.role)})</span></div>
        <div class="tl-body">${extra}</div>
        <div class="tl-hash">hash ${esc(short(ev.hash, 24))} ← prev ${esc(short(ev.prev_hash, 16))}</div></li>`;
    }).join("") : `<li class="empty">NO EVENTS</li>`;

    openModal(`EVIDENCE ${esc(e.id)}`, `
      <div class="modal-grid">
        <div class="mkv"><b>NAME</b><span>${esc(e.name)} ${e.encrypted ? '<span class="badge purple">SEALED AES-GCM</span>' : ""}</span></div>
        <div class="mkv"><b>CASE</b><span>${esc(e.case_id)}${e.case_title ? " — " + esc(e.case_title) : ""}</span></div>
        <div class="mkv"><b>CLASSIFICATION</b><span>${esc(e.kind)} · ${esc(e.mime)}</span></div>
        <div class="mkv"><b>SIZE / ENTROPY</b><span>${fmtBytes(e.bytes)} · ${Number(e.entropy).toFixed(4)} bits/byte</span></div>
        <div class="mkv"><b>SHA-256 BASELINE</b><span class="hash-cell" data-copy="${esc(e.baseline)}">${esc(e.baseline)}</span></div>
        <div class="mkv"><b>LAST OBSERVED</b><span>${e.observed ? esc(e.observed) : "— not verified yet —"}</span></div>
        <div class="mkv"><b>STATE</b><span>${statusBadge(e.status)} ${e.ioc_flag ? '<span class="badge bad">IOC</span>' : ""}</span></div>
        <div class="mkv"><b>CUSTODIAN</b><span>${esc(e.custodian)}</span></div>
        <div class="mkv"><b>REGISTERED</b><span>${esc(fmtTs(e.registered))}</span></div>
        <div class="mkv"><b>LAST VERIFICATION</b><span>${e.verified ? esc(fmtTs(e.verified)) : "—"}</span></div>
      </div>
      <div class="mkv"><b>DESCRIPTION</b><span>${esc(e.description) || "—"}</span></div>
      ${e.ioc_flag ? iocHtml : ""}

      <div class="modal-section"><h4>INTEGRITY VERIFICATION</h4>
        <div class="row-actions" style="padding:0">
          ${can("INVESTIGATOR") ? `<button class="btn primary" id="ed-verify"><svg><use href="#ic-check"></use></svg>VERIFY SHA-256 NOW</button>` : `<span class="match-hint">Verification requires INVESTIGATOR or ADMIN</span>`}
        </div>
        <div id="ed-verify-result"></div>
        <p class="hint" style="padding:8px 0 0">${esc(e.forensic_note || "")}</p>
      </div>

      <div class="modal-section"><h4>CUSTODY TRANSFER</h4>
        ${can("INVESTIGATOR") ? `
        <div class="transfer-row">
          <label class="field"><span class="field-label">NEW CUSTODIAN *</span>
            <input id="ed-to" maxlength="100" placeholder="e.g., Vault Operator"></label>
          <label class="field"><span class="field-label">REASON *</span>
            <input id="ed-reason" maxlength="1000" placeholder="e.g., Sealed storage rack B"></label>
          <button class="btn" id="ed-transfer"><svg><use href="#ic-chain"></use></svg>TRANSFER</button>
        </div>` : `<p class="hint" style="padding:0">Transfers require INVESTIGATOR or ADMIN</p>`}
      </div>

      <div class="modal-section"><h4>CUSTODY TIMELINE — ${tl.events.length} EVENT(S)</h4>
        <ul class="timeline">${tlHtml}</ul>
      </div>

      ${can("ADMIN") ? `
      <div class="danger-zone"><span class="dz-label">ADMIN ZONE</span>
        <button class="btn danger sm" id="ed-delete"><svg><use href="#ic-trash"></use></svg>DELETE EVIDENCE</button>
        <span class="match-hint">Ledger history is preserved (append-only)</span>
      </div>` : ""}
      <div class="row-actions" style="padding:14px 0 0"><button class="btn ghost" data-close>CLOSE</button></div>`);

    $$("#modal-body .hash-cell[data-copy]").forEach((el) => el.onclick = async () => {
      try { await navigator.clipboard.writeText(el.dataset.copy); toast("SHA-256 copied", "success", "CLIPBOARD"); } catch {}
    });

    $("#ed-verify")?.addEventListener("click", async (ev) => {
      ev.target.disabled = true;
      try {
        const d = await api(`/evidence/${encodeURIComponent(id)}/verify`, { method: "POST" });
        const ok = d.status === "INTACT";
        $("#ed-verify-result").innerHTML = `
          <div class="verify-result ${ok ? "ok" : "bad"}">${ok ? "✔ INTACT — digest matches baseline" : "✘ TAMPERED — digest mismatch"}
            <span class="vr-detail">observed: ${esc(d.observed || "n/a")} · ${esc(fmtTs(d.timestamp))}<br>${esc(d.forensic_note)}</span></div>`;
        toast(`${id}: ${d.status}`, ok ? "success" : "error", "INTEGRITY CHECK");
        if (!ok) refreshBadge();
      } catch (e) { toast(e.message, "error"); }
      ev.target.disabled = false;
    });

    $("#ed-transfer")?.addEventListener("click", async () => {
      const to = $("#ed-to").value.trim(), why = $("#ed-reason").value.trim();
      if (!to || why.length < 3) { toast("Custodian and a reason (3+ chars) are required", "warn"); return; }
      try {
        const d = await api(`/evidence/${encodeURIComponent(id)}/transfer`, {
          method: "POST", body: { custodian: to, reason: why },
        });
        toast(`${d.previous} → ${d.current}`, "success", "CUSTODY TRANSFERRED");
        openEvidenceDetail(id);
        if (state.view === "evidence") loadEvidence();
      } catch (e) { toast(e.message, "error"); }
    });

    $("#ed-delete")?.addEventListener("click", () => openEvidenceDelete(id));
  } catch (e) { toast(e.message, "error"); }
}

function openEvidenceDelete(id) {
  openModal("⚠ DELETE EVIDENCE — ADMIN ONLY", `
    <p class="hint" style="margin:0 0 12px">Removes <b>${esc(id)}</b> from the locker in one transaction.
    SHA-256 baselines, custody history and verification results remain in the append-only audit ledger.</p>
    <div class="mkv"><b>TYPE THE EVIDENCE ID TO CONFIRM</b>
      <input id="del-confirm" class="confirm-input" placeholder="${esc(id)}" autocomplete="off"></div>
    <div class="row-actions" style="padding:14px 0 0">
      <button class="btn danger" id="del-go" disabled><svg><use href="#ic-trash"></use></svg>DELETE EVIDENCE</button>
      <button class="btn ghost" data-close>CANCEL</button>
    </div>`);
  const inp = $("#del-confirm"), go = $("#del-go");
  inp.oninput = () => { go.disabled = inp.value.trim() !== id; };
  go.onclick = async () => {
    try {
      await api(`/evidence/${encodeURIComponent(id)}`, { method: "DELETE" });
      closeModal();
      toast(`${id} removed — audit history preserved`, "success", "EVIDENCE DELETED");
      loadEvidence();
    } catch (e) { toast(e.message, "error"); }
  };
}

/* ------------------------------ comparator ---------------------------- */
function initComparator() {
  $$(".mode-tab[data-side]").forEach((tab) => {
    tab.onclick = () => {
      const side = tab.dataset.side, mode = tab.dataset.mode;
      $$(`.mode-tab[data-side="${side}"]`).forEach((t) => t.classList.toggle("active", t === tab));
      $(`#${side}-${mode}-pane`).classList.remove("hidden");
      $(`#${side}-${mode === "file" ? "text" : "file"}-pane`).classList.add("hidden");
      if (side === "baseline") state.baselineMode = mode; else state.targetMode = mode;
    };
  });
  ["baseline", "target"].forEach((side) => {
    $(`#${side}-file`).onchange = (e) => {
      const f = e.target.files[0];
      $(`#${side}-file-label`).textContent = f ? `${f.name} — ${fmtBytes(f.size)}` :
        (side === "baseline" ? "Select source file…" : "Select suspect file…");
    };
  });
  $("#cmp-run").onclick = runCompare;
  $("#cmp-record").onclick = recordCompare;
}

async function runCompare() {
  const btn = $("#cmp-run");
  btn.disabled = true; btn.innerHTML = '<svg><use href="#ic-refresh"></use></svg>COMPUTING…';
  try {
    const fd = new FormData();
    const bf = $("#baseline-file").files[0], tf = $("#target-file").files[0];
    if (state.baselineMode === "file") { if (!bf) throw new Error("Select a Baseline/Source file (or switch to pasted text)"); fd.append("baseline_file", bf, bf.name); }
    else { const t = $("#baseline-text").value; if (!t) throw new Error("Paste Baseline/Source content"); fd.append("baseline_text", t); }
    if (state.targetMode === "file") { if (!tf) throw new Error("Select a Target/Suspect file (or switch to pasted text)"); fd.append("target_file", tf, tf.name); }
    else { const t = $("#target-text").value; if (!t) throw new Error("Paste Target/Suspect content"); fd.append("target_text", t); }

    const d = await api("/compare", { method: "POST", form: fd });
    state.lastCompare = d;
    const match = d.verdict === "MATCH";
    const banner = $("#cmp-verdict");
    banner.className = "verdict-banner " + (match ? "match" : "mismatch");
    banner.innerHTML = `${match ? "✔" : "✘"} VERDICT: ${esc(d.verdict)} — ${match ? "BYTE-IDENTICAL" : "DIGESTS DIFFER"}`;
    $("#cmp-stamp").textContent = `${d.compared_at} · by ${d.compared_by}`;
    const col = (label, m) => `
      <div class="cmp-col"><h4>${label}</h4>
        <div class="cmp-kv"><b>NAME</b><span>${esc(m.name)}</span></div>
        <div class="cmp-kv"><b>SHA-256</b><span class="hash-cell" data-copy="${esc(m.sha256)}">${esc(m.sha256)}</span></div>
        <div class="cmp-kv"><b>SIZE</b><span>${fmtBytes(m.bytes)} (${m.bytes} bytes)</span></div>
        <div class="cmp-kv"><b>ENTROPY</b><span>${Number(m.entropy).toFixed(4)} bits/byte</span></div>
        <div class="cmp-kv"><b>MIME</b><span>${esc(m.mime)}</span></div>
      </div>`;
    $("#cmp-cols").innerHTML = col("BASELINE / SOURCE", d.baseline) + col("TARGET / SUSPECT", d.target);
    $$("#cmp-cols .hash-cell").forEach((el) => el.onclick = async () => {
      try { await navigator.clipboard.writeText(el.dataset.copy); toast("Digest copied", "success", "CLIPBOARD"); } catch {}
    });
    $("#cmp-result").classList.remove("hidden");
    $("#cmp-reason").placeholder = match
      ? "e.g., Verified identical copy retained for cross-check"
      : "e.g., Suspect copy diverges from sealed baseline after transfer";
    $("#cmp-record").disabled = !can("INVESTIGATOR");
    toast(`${d.verdict}: ${short(d.baseline.sha256, 12)} vs ${short(d.target.sha256, 12)}`, match ? "success" : "warn", "COMPARISON COMPLETE");
    $("#cmp-result").scrollIntoView({ behavior: "smooth", block: "nearest" });
  } catch (e) { toast(e.message, "error"); }
  btn.disabled = false; btn.innerHTML = '<svg><use href="#ic-compare"></use></svg>COMPARE NOW';
}

async function recordCompare() {
  const d = state.lastCompare;
  if (!d) { toast("Run a comparison first", "warn"); return; }
  const reason = $("#cmp-reason").value.trim();
  if (reason.length < 3) { toast("Enter a reason for the custody log (3+ characters)", "warn"); $("#cmp-reason").focus(); return; }
  try {
    const r = await api("/compare/record", {
      method: "POST",
      body: {
        baseline_sha256: d.baseline.sha256, target_sha256: d.target.sha256,
        verdict: d.verdict, reason,
        baseline_name: d.baseline.name, target_name: d.target.name,
        baseline_bytes: d.baseline.bytes, target_bytes: d.target.bytes,
        baseline_entropy: d.baseline.entropy, target_entropy: d.target.entropy,
      },
    });
    toast(`${d.verdict} recorded as ledger event #${r.event_id}`, "success", "CUSTODY LOG");
    $("#cmp-reason").value = "";
    $("#cmp-record").disabled = true;
  } catch (e) { toast(e.message, "error"); }
}

/* ------------------------------ audit --------------------------------- */
let auditCache = { actions: [] };
async function loadAudit() {
  const action = $("#audit-action-filter").value;
  const actor = $("#audit-actor").value.trim();
  const target = $("#audit-target").value.trim();
  const q = $("#audit-q").value.trim();
  const limit = $("#audit-limit").value;
  const d = await api(`/audit?action=${encodeURIComponent(action)}&actor=${encodeURIComponent(actor)}&target=${encodeURIComponent(target)}&q=${encodeURIComponent(q)}&limit=${limit}`);
  auditCache = d;

  const sel = $("#audit-action-filter");
  const cur = sel.value;
  sel.innerHTML = `<option value="">ALL EVENT TYPES</option>` +
    d.actions.map((a) => `<option value="${esc(a)}">${esc(a)}</option>`).join("");
  sel.value = cur;

  const tbody = $("#audit-table tbody");
  tbody.innerHTML = d.events.length ? d.events.map((e) => `
    <tr data-id="${e.id}">
      <td style="color:var(--dim)">${e.id}</td>
      <td style="white-space:nowrap;font-size:10.8px">${esc(e.ts)}</td>
      <td><span class="event-pill ${EVENT_CLASS[e.action] || "mute"}">${esc(ACTION_LABEL[e.action] || e.action)}</span></td>
      <td>${esc(e.actor)}<div class="t-sub">${esc(e.role)}</div></td>
      <td><span class="mono-id" data-target="${esc(e.target)}">${esc(e.target)}</span></td>
      <td class="reason-cell" title="${esc(e.reason)}">${esc(e.reason)}${e.previous_custodian ? ` <b style="color:var(--purple)">${esc(e.previous_custodian)}→${esc(e.new_custodian)}</b>` : ""}</td>
      <td><span class="hashlink">hash <b>${esc(short(e.hash, 10))}</b></span><span class="hashlink">prev ${esc(short(e.prev_hash, 10))}</span></td>
    </tr>`).join("")
    : `<tr><td colspan="7" class="empty">NO EVENTS MATCH YOUR FILTER</td></tr>`;

  $("#audit-count").textContent =
    `SHOWING ${d.returned} / ${d.total_matching} MATCHING (LEDGER TOTAL) // CHAIN ${d.chain_valid ? "VALID ✔" : "BROKEN ✘"} // ${d.chain_checked} VERIFIED`;

  const banner = $("#chain-banner");
  banner.classList.remove("hidden");
  if (d.chain_valid) {
    banner.className = "chain-banner valid";
    banner.innerHTML = `<svg><use href="#ic-check"></use></svg> AUDIT CHAIN VALID — ${d.chain_checked} events, every prev_hash → hash link re-derived OK
      <span class="sub">// append-only triggers block UPDATE/DELETE on the ledger</span>`;
  } else {
    banner.className = "chain-banner invalid";
    banner.innerHTML = `<svg><use href="#ic-bell"></use></svg> TAMPERING DETECTED — re-run verification for details`;
  }
  setChainChip(d.chain_valid, d.chain_checked);

  tbody.onclick = (ev) => {
    const t = ev.target.closest("[data-target]");
    if (t) { $("#audit-target").value = t.dataset.target; loadAudit(); }
  };
}

async function verifyChainInteractive() {
  try {
    const d = await api("/audit/verify", { method: "POST" });
    const banner = $("#chain-banner");
    banner.classList.remove("hidden");
    $$("#audit-table tbody tr").forEach((r) => r.classList.remove("broken"));
    if (d.valid) {
      banner.className = "chain-banner valid";
      banner.innerHTML = `<svg><use href="#ic-check"></use></svg> CHAIN VERIFIED — ${d.checked} events intact at ${esc(d.checked_at)}
        <span class="sub">// every digest matches its canonical re-computation</span>`;
      toast(`Audit chain VALID — ${d.checked} events verified`, "success", "CHAIN CHECK");
    } else {
      banner.className = "chain-banner invalid";
      banner.innerHTML = `<svg><use href="#ic-bell"></use></svg> TAMPERING DETECTED at event #${d.broken_id} — ${esc(d.reason)}
        <span class="sub">// ${d.checked} events checked at ${esc(d.checked_at)}</span>`;
      toast(`Chain BROKEN at event #${d.broken_id}: ${d.reason}`, "error", "CHAIN CHECK");
      const row = $(`#audit-table tr[data-id="${d.broken_id}"]`);
      if (row) { row.classList.add("broken"); row.scrollIntoView({ behavior: "smooth", block: "center" }); }
      else loadAudit();
    }
    setChainChip(d.valid, d.checked);
  } catch (e) { toast(e.message, "error"); }
}

/* ------------------------------ IOC ----------------------------------- */
const IOC_TYPE_BADGE = { hash: "info", ip: "warn", domain: "purple", keyword: "mute", extension: "bad", lolbin: "purple", tool: "info" };
const sevBadge = (s) => `<span class="badge ${s === "critical" ? "crit" : s === "high" ? "bad" : s === "medium" ? "warn" : "info"}">${esc(s)}</span>`;

async function loadIoc() {
  const type = $("#ioc-type-filter")?.value || "";
  const severity = $("#ioc-sev-filter")?.value || "";
  const status = $("#ioc-status-filter")?.value || "";
  const source = ($("#ioc-source-filter")?.value || "").trim();
  const wl = await api(`/ioc/watchlist?type=${encodeURIComponent(type)}&severity=${encodeURIComponent(severity)}&status=${encodeURIComponent(status)}&source=${encodeURIComponent(source)}`);
  state.iocEntries = wl.entries;
  $("#ioc-updated").textContent = "UPDATED " + wl.updated;
  $("#ioc-note").textContent = wl.note;
  $("#ioc-counts").innerHTML =
    Object.entries(wl.severity_counts || {}).map(([k, v]) =>
      `<div class="ioc-chip sev-${esc(k)}"><b>${v}</b> ${esc(k).toUpperCase()}</div>`).join("") +
    Object.entries(wl.counts).map(([k, v]) =>
      `<div class="ioc-chip"><b>${v}</b> ${esc(k).toUpperCase()}</div>`).join("") +
    `<div class="ioc-chip"><b>${wl.total_all}</b> TOTAL${wl.disabled_total ? ` · ${wl.disabled_total} DISABLED` : ""}</div>`;
  $("#ioc-filter-count").textContent = `SHOWING ${wl.entries.length} / ${wl.total_all}`;
  $("#ioc-table-foot").textContent =
    `${wl.entries.length} INDICATOR(S) MATCH FILTER // ${wl.total_all} TOTAL IN WATCHLIST // ${wl.disabled_total} DISABLED`;
  $("#ioc-table tbody").innerHTML = wl.entries.length ? wl.entries.map((e) => `
    <tr data-id="${e.id ?? ""}">
      <td><span class="badge ${IOC_TYPE_BADGE[e.type] || "mute"}">${esc(e.type)}</span></td>
      <td style="word-break:break-all;color:var(--amber);font-size:11.3px">${esc(e.value)}</td>
      <td>${esc(e.label)}${e.note ? `<div class="t-sub" title="${esc(e.note)}">${esc(e.note.slice(0, 60))}${e.note.length > 60 ? "…" : ""}</div>` : ""}</td>
      <td>${sevBadge(e.severity)}</td>
      <td>${e.mitre ? `<span class="badge info">${esc(e.mitre)}</span>` : "—"}</td>
      <td style="color:var(--dim);font-size:11px">${esc(e.source)}</td>
      <td>${e.enabled === false ? '<span class="badge mute">DISABLED</span>' : '<span class="badge ok">ON</span>'}</td>
      <td class="act">${can("INVESTIGATOR") && e.id != null ? `
        <button class="btn ghost sm" data-act="edit">EDIT</button>
        <button class="btn danger sm" data-act="del" title="Delete"><svg><use href="#ic-trash"></use></svg></button>` : "—"}</td>
    </tr>`).join("")
    : `<tr><td colspan="8" class="empty">NO INDICATORS MATCH YOUR FILTER</td></tr>`;

  $("#ioc-table tbody").onclick = (ev) => {
    const btn = ev.target.closest("[data-act]");
    const id = ev.target.closest("tr")?.dataset.id;
    if (!btn || !id) return;
    const entry = (state.iocEntries || []).find((x) => String(x.id) === String(id));
    if (btn.dataset.act === "edit") openIocEdit(entry);
    if (btn.dataset.act === "del") openIocDelete(entry);
  };
}

function openIocEdit(e) {
  if (!e) return;
  openModal(`EDIT INDICATOR — ${esc(e.type).toUpperCase()}`, `
    <div class="mkv"><b>VALUE</b><span class="hash-cell">${esc(e.value)}</span></div>
    <form id="ioc-edit-form" style="margin-top:10px">
      <label class="field"><span class="field-label">LABEL / DESCRIPTION</span>
        <input id="ie-label" maxlength="300" value="${esc(e.label)}"></label>
      <div class="modal-grid">
        <label class="field"><span class="field-label">SEVERITY</span>
          <select id="ie-sev" class="select" style="width:100%">
            ${["low", "medium", "high", "critical"].map((s) =>
              `<option value="${s}" ${e.severity === s ? "selected" : ""}>${s.toUpperCase()}</option>`).join("")}
          </select></label>
        <label class="field"><span class="field-label">MITRE TECHNIQUE</span>
          <input id="ie-mitre" maxlength="60" value="${esc(e.mitre || "")}" placeholder="e.g., T1486, T1059"></label>
      </div>
      <label class="field"><span class="field-label">ANALYST NOTE</span>
        <textarea id="ie-note" rows="3" maxlength="500">${esc(e.note || "")}</textarea></label>
      <label class="field" style="display:flex;gap:9px;align-items:center;cursor:pointer">
        <input type="checkbox" id="ie-enabled" ${e.enabled === false ? "" : "checked"} style="width:auto">
        <span style="font-size:12px">Indicator <b>enabled</b> (active in scans & re-scan)</span></label>
      <div class="row-actions" style="padding:6px 0 0">
        <button class="btn primary" type="submit"><svg><use href="#ic-check"></use></svg>SAVE CHANGES</button>
        <button class="btn ghost" type="button" data-close>CANCEL</button>
      </div>
    </form>`);
  $("#ioc-edit-form").onsubmit = async (ev) => {
    ev.preventDefault();
    try {
      await api(`/ioc/${e.id}`, { method: "PATCH", body: {
        label: $("#ie-label").value.trim(), severity: $("#ie-sev").value,
        mitre: $("#ie-mitre").value.trim(), note: $("#ie-note").value.trim(),
        enabled: $("#ie-enabled").checked,
      }});
      closeModal();
      toast("Indicator updated", "success", "IOC UPDATED");
      loadIoc();
    } catch (err) { toast(err.message, "error"); }
  };
}

function openIocDelete(e) {
  if (!e) return;
  openModal("⚠ REMOVE INDICATOR", `
    <p class="hint" style="margin:0 0 12px">Remove <b>${esc(e.value)}</b> from the watchlist?
    ${e.builtin ? "This is a built-in indicator — it will return on the next server restart." : "This analyst-added indicator is removed permanently."}</p>
    <div class="row-actions" style="padding:0">
      <button class="btn danger" id="ioc-del-go"><svg><use href="#ic-trash"></use></svg>REMOVE INDICATOR</button>
      <button class="btn ghost" data-close>CANCEL</button>
    </div>`);
  $("#ioc-del-go").onclick = async () => {
    try {
      await api(`/ioc/${e.id}`, { method: "DELETE" });
      closeModal();
      toast("Indicator removed", "success", "IOC REMOVED");
      loadIoc();
    } catch (err) { toast(err.message, "error"); }
  };
}

function openIocAdd() {
  openModal("ADD INDICATOR TO WATCHLIST", `
    <form id="ioc-add-form">
      <div class="modal-grid">
        <label class="field"><span class="field-label">TYPE *</span>
          <select id="ia-type" class="select" style="width:100%">
            <option value="hash">HASH (64-hex SHA-256)</option><option value="ip">IP / CIDR</option>
            <option value="domain">DOMAIN / C2</option><option value="keyword">KEYWORD / TOOLBAR PATTERN</option>
            <option value="extension">RANSOMWARE EXTENSION</option><option value="lolbin">LOLBIN</option>
            <option value="tool">ATTACK TOOL KEYWORD</option>
          </select></label>
        <label class="field"><span class="field-label">SEVERITY *</span>
          <select id="ia-sev" class="select" style="width:100%">
            <option value="medium">MEDIUM</option><option value="low">LOW</option>
            <option value="high">HIGH</option><option value="critical">CRITICAL</option>
          </select></label>
      </div>
      <label class="field"><span class="field-label">INDICATOR VALUE *</span>
        <input id="ia-value" maxlength="300" required placeholder="e.g. a3f8c2…64-hex · 10.0.0.0/8 · evil.example · .lockbit"></label>
      <label class="field"><span class="field-label">LABEL / DESCRIPTION *</span>
        <input id="ia-label" maxlength="300" required placeholder="What it is and why it matters"></label>
      <div class="modal-grid">
        <label class="field"><span class="field-label">SOURCE</span>
          <input id="ia-source" maxlength="120" value="analyst" placeholder="analyst / MISP / internal"></label>
        <label class="field"><span class="field-label">MITRE TECHNIQUE</span>
          <input id="ia-mitre" maxlength="60" placeholder="e.g., T1486, T1071.001"></label>
      </div>
      <label class="field"><span class="field-label">NOTE</span>
        <textarea id="ia-note" rows="2" maxlength="500" placeholder="Context, sighting history…"></textarea></label>
      <div class="row-actions" style="padding:4px 0 0">
        <button class="btn primary" type="submit"><svg><use href="#ic-plus"></use></svg>ADD INDICATOR</button>
        <button class="btn ghost" type="button" data-close>CANCEL</button>
      </div>
    </form>`);
  $("#ioc-add-form").onsubmit = async (ev) => {
    ev.preventDefault();
    try {
      await api("/ioc", { method: "POST", body: {
        type: $("#ia-type").value, value: $("#ia-value").value.trim(),
        label: $("#ia-label").value.trim(), severity: $("#ia-sev").value,
        source: $("#ia-source").value.trim() || "analyst",
        mitre: $("#ia-mitre").value.trim(), note: $("#ia-note").value.trim(),
        enabled: true,
      }});
      closeModal();
      toast("Indicator added to watchlist", "success", "IOC ADDED");
      loadIoc();
      refreshBadge();
    } catch (err) { toast(err.message, "error"); }
  };
}

function openIocImport() {
  openModal("BULK IMPORT INDICATORS", `
    <p class="hint" style="margin:0 0 10px">Paste a JSON array <code>[{"type":"domain","value":"…","severity":"high"}]</code>
      or CSV with header <code>type,value,label,severity,source,note,mitre,enabled</code>.
      Duplicates are skipped; invalid rows counted.</p>
    <form id="ioc-import-form">
      <label class="field"><span class="field-label">FORMAT</span>
        <select id="im-format" class="select" style="width:100%"><option value="json">JSON</option><option value="csv">CSV</option></select></label>
      <label class="field"><span class="field-label">PAYLOAD *</span>
        <textarea id="im-data" rows="9" required placeholder='[{"type":"keyword","value":"eviltool","severity":"high","mitre":"T1588.002"}]'></textarea></label>
      <div class="row-actions" style="padding:4px 0 0">
        <button class="btn primary" type="submit"><svg><use href="#ic-upload"></use></svg>IMPORT</button>
        <button class="btn ghost" type="button" data-close>CANCEL</button>
      </div>
    </form>`);
  $("#ioc-import-form").onsubmit = async (ev) => {
    ev.preventDefault();
    try {
      const d = await api("/ioc/import", { method: "POST", body: {
        format: $("#im-format").value, data: $("#im-data").value,
      }});
      closeModal();
      toast(`${d.imported} added · ${d.duplicates} duplicate(s) skipped · ${d.invalid} invalid`, "success", "IOC IMPORT");
      loadIoc();
    } catch (err) { toast(err.message, "error"); }
  };
}

async function exportIoc(format) {
  try {
    const res = await fetch(`/api/ioc/export?format=${format}`, {
      headers: store.get() ? { Authorization: "Bearer " + store.get() } : {},
      credentials: "include",
    });
    if (!res.ok) throw new Error(`Export failed (HTTP ${res.status})`);
    const blob = await res.blob();
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `tracevault-ioc-watchlist.${format === "csv" ? "csv" : "json"}`;
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 4000);
    toast(`Watchlist exported as ${format.toUpperCase()}`, "success", "EXPORT");
  } catch (e) { toast(e.message, "error"); }
}

async function rescanAllEvidence(btn) {
  btn.disabled = true;
  const old = btn.innerHTML;
  btn.innerHTML = '<svg><use href="#ic-refresh"></use></svg>SCANNING…';
  try {
    const d = await api("/ioc/rescan", { method: "POST" });
    const msg = `${d.scanned} scanned · ${d.flagged} flagged · ${d.new_matches} new match(es)` +
      (d.sealed_skipped ? ` · ${d.sealed_skipped} sealed skipped` : "");
    if (d.new_matches > 0) {
      toast(msg + " — Security Alerts raised", "warn", "IOC RE-SCAN");
      refreshBadge();
    } else {
      toast(msg, "success", "IOC RE-SCAN");
    }
    loadIoc();
  } catch (e) { toast(e.message, "error"); }
  btn.disabled = false; btn.innerHTML = old;
}

async function runIocCheck() {
  const text = $("#ioc-input").value;
  if (!text.trim()) { toast("Paste a hash, IP or text to scan", "warn"); return; }
  try {
    const d = await api("/ioc/check", { method: "POST", body: { text } });
    const box = $("#ioc-result");
    if (!d.matches.length) {
      box.innerHTML = `<div class="verify-result ok" style="margin:14px 16px">✔ NO WATCHLIST MATCHES
        <span class="vr-detail">scanned ${d.scanned.hashes} hash(es) · ${d.scanned.ips} IP(s) · ${d.scanned.domains} domain(s) + keyword sweep against ${d.watchlist_total} indicators at ${esc(d.checked_at)}</span></div>`;
      toast("No IOC matches", "success", "IOC CHECK");
      return;
    }
    box.innerHTML = `
      <div class="scan-summary"><span>⚠ <b>${d.matches.length}</b> MATCH(ES)</span>
        <span>hashes <b>${d.scanned.hashes}</b></span><span>IPs <b>${d.scanned.ips}</b></span>
        <span>domains <b>${d.scanned.domains}</b></span><span>at ${esc(d.checked_at)}</span></div>
      <ul class="hit-list">${d.matches.map((m) => `
        <li><span class="hit-icon ${esc(m.severity)}">!</span>
          <div class="hit-main"><b>${esc(m.label)}</b>
            <span class="hit-val">${esc(m.value)}</span>
            <span class="hit-meta">${esc(m.type).toUpperCase()} · ${esc(m.severity).toUpperCase()} · matched on "${esc(m.matched_on)}" · ${esc(m.source)}</span>
          </div><span class="badge bad">SUSPICIOUS</span></li>`).join("")}</ul>`;
    toast(`${d.matches.length} IOC match(es) found`, "warn", "IOC HIT");
  } catch (e) { toast(e.message, "error"); }
}

/* ------------------------------ alerts -------------------------------- */
let alertCache = [];
async function loadAlerts() {
  const d = await api("/alerts?limit=500");
  alertCache = d.alerts;
  setBadge(d.total);
  $("#alert-chips").innerHTML = Object.entries(d.counts).map(([k, v]) =>
    `<span class="event-pill ${EVENT_CLASS[k] || "mute"}">${esc(k)} · ${v}</span>`).join("");
  renderAlerts();
}
function renderAlerts() {
  const type = $("#alert-filter").value;
  const q = $("#alert-q").value.toLowerCase();
  const items = alertCache.filter((a) =>
    (!type || a.action === type) &&
    (!q || [a.actor, a.target, a.reason, a.label].join(" ").toLowerCase().includes(q)));
  $("#alerts-list").innerHTML = items.length ? items.map((a) => `
    <li><span class="alert-sev ${esc(a.severity)}"></span>
      <div class="alert-body">
        <div class="alert-top">
          <span class="alert-label ${esc(a.severity)}">${esc(a.label)}</span>
          <span class="event-pill ${EVENT_CLASS[a.action] || "mute"}">${esc(a.action)}</span>
          <span class="badge ${a.severity === "critical" ? "crit" : a.severity === "high" ? "bad" : "warn"}">${esc(a.severity)}</span>
        </div>
        <div class="alert-reason">${esc(a.reason)}</div>
        <div class="alert-meta">#${a.id} · ${esc(a.ts)} · actor ${esc(a.actor)} (${esc(a.role)}) · target ${esc(a.target)}</div>
      </div></li>`).join("")
    : `<li class="empty">NO ALERTS MATCH THIS FILTER</li>`;
  $("#alerts-count").textContent = `${items.length} SHOWN / ${alertCache.length} LOADED / ${alertCache.length} TOTAL SECURITY EVENTS`;
}

/* ------------------------------ threat archive ------------------------ */
let threatCache = [];
async function loadThreats() {
  const q = $("#threat-search").value.trim();
  const cat = $("#threat-cat-filter").value;
  const d = await api(`/threats?q=${encodeURIComponent(q)}&category=${encodeURIComponent(cat)}`);
  threatCache = d.threats || [];
  const sel = $("#threat-cat-filter"), cur = sel.value;
  sel.innerHTML = `<option value="">ALL CATEGORIES</option>` +
    (d.categories || []).map((c) => `<option value="${esc(c)}">${esc(String(c).toUpperCase())}</option>`).join("");
  sel.value = cur;
  const catBadge = (cat) => {
    const c = String(cat || "").toLowerCase();
    const cls = c.includes("ransom") || c.includes("wiper") ? "bad"
      : c.includes("supply") || c.includes("sabotage") ? "purple"
      : c.includes("breach") || c.includes("theft") || c.includes("data") ? "warn" : "info";
    return `<span class="badge ${cls}">${esc(cat)}</span>`;
  };
  $("#threat-grid").innerHTML = threatCache.length ? threatCache.map((t) => `
    <article class="threat-card" data-id="${esc(t.id)}" tabindex="0">
      <div class="tc-top">
        <span class="tc-year">${esc(t.year)}</span>
        ${catBadge(t.category)}
      </div>
      <h3>${esc(t.name)}</h3>
      <div class="tc-actor">${esc(t.actor)}</div>
      <p class="tc-sum">${esc((t.summary || "").slice(0, 150))}${(t.summary || "").length > 150 ? "…" : ""}</p>
      <div class="tc-foot">
        <span class="tc-mitre">${esc(t.mitre || "")}</span>
        <span class="tc-open">OPEN DOSSIER →</span>
      </div>
    </article>`).join("")
    : `<div class="empty">NO THREATS MATCH YOUR FILTER</div>`;
  $$("#threat-grid .threat-card").forEach((el) => {
    el.onclick = () => openThreatDetail(el.dataset.id);
    el.onkeydown = (e) => { if (e.key === "Enter") openThreatDetail(el.dataset.id); };
  });
}

async function openThreatDetail(id) {
  try {
    const t = await api(`/threats/${encodeURIComponent(id)}`);
    const prose = (txt) => txt
      ? `<p class="dossier-text">${esc(txt)}</p>`
      : `<p class="hint">— none recorded —</p>`;
    const mitre = String(t.mitre || "").trim()
      ? `<div class="mitre-row">${t.mitre.split(",").map((m) => m.trim()).filter(Boolean)
          .map((m) => `<span class="badge info">${esc(m)}</span>`).join(" ")}</div>`
      : `<p class="hint">— none recorded —</p>`;
    const linked = Array.isArray(t.linked_cases) ? t.linked_cases : [];
    if (!state.caseOptionsCache && can("INVESTIGATOR")) {
      try { const d = await api("/cases"); state.caseOptionsCache = d.cases; } catch {}
    }
    openModal(`THREAT DOSSIER — ${esc(t.name)}`, `
      <div class="modal-grid">
        <div class="mkv"><b>YEAR</b><span>${esc(t.year)}</span></div>
        <div class="mkv"><b>CATEGORY</b><span>${esc(t.category)}</span></div>
        <div class="mkv"><b>THREAT ACTOR</b><span>${esc(t.actor)}</span></div>
        <div class="mkv"><b>AFFECTED SECTOR</b><span>${esc(t.sector)}</span></div>
        <div class="mkv" style="grid-column:1/-1"><b>ATTACK VECTOR</b><span>${esc(t.vector)}</span></div>
      </div>
      <div class="mkv"><b>HOW IT HAPPENED</b><span>${esc(t.summary)}</span></div>
      <div class="modal-section"><h4>KEY IOCs / TTPs — MITRE ATT&CK</h4>${mitre}</div>
      <div class="modal-section"><h4>INDICATORS & TECHNIQUES</h4>${prose(t.iocs)}</div>
      <div class="modal-section"><h4>FORENSIC ARTIFACTS & LESSONS LEARNED</h4>${prose(t.lessons)}</div>
      <div class="modal-section"><h4>LINKED TRACEVAULT CASES (${linked.length})</h4>
        ${linked.length ? `<ul class="dossier-list">${linked.map((cid) => `<li><b>${esc(cid)}</b></li>`).join("")}</ul>`
          : `<p class="hint">No cases linked to this archetype yet.</p>`}
        ${can("INVESTIGATOR") ? `
        <div class="transfer-row" style="margin-top:8px">
          <label class="field grow"><span class="field-label">LINK A CASE</span>
            <select id="th-case" class="select" style="width:100%">
              ${(state.caseOptionsCache || []).map((c) => `<option value="${esc(c.id)}">${esc(c.id)} — ${esc(c.title)}</option>`).join("") || `<option value="">NO CASES — CREATE ONE FIRST</option>`}
            </select></label>
          <label class="field grow"><span class="field-label">NOTE</span>
            <input id="th-note" maxlength="200" placeholder="e.g., Similar TTPs to ${esc(t.name)}"></label>
          <button class="btn" id="th-link"><svg><use href="#ic-plus"></use></svg>LINK</button>
        </div>` : `<p class="hint">Linking cases requires INVESTIGATOR or ADMIN.</p>`}
      </div>
      <div class="row-actions" style="padding:14px 0 0">
        <button class="btn ghost" data-close>CLOSE</button>
      </div>`);
    $("#th-link")?.addEventListener("click", async () => {
      const caseId = $("#th-case").value;
      if (!caseId) { toast("Create a case first", "warn"); return; }
      try {
        await api(`/cases/${encodeURIComponent(caseId)}/threats`, {
          method: "POST", body: { threat_id: t.id, note: $("#th-note").value.trim() },
        });
        toast(`Case ${caseId} linked to ${t.name}`, "success", "ARCHETYPE LINKED");
        openThreatDetail(t.id);
        if (state.view === "cases") loadCases();
      } catch (e) { toast(e.message, "error"); }
    });
  } catch (e) { toast(e.message, "error"); }
}

/* ------------------------------ report -------------------------------- */
async function downloadReport() {
  try {
    const d = await api("/report");
    state.lastReport = d;
    const blob = new Blob([JSON.stringify(d, null, 2)], { type: "application/json" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `tracevault-report-${(d.exported_at || "").replace(/:/g, "")}.json`;
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 4000);
    showReportMeta(d);
    toast(`Signed report exported — key ${d.signature.key_id}`, "success", "EXPORT");
  } catch (e) { toast(e.message, "error"); }
}

function showReportMeta(d) {
  const box = $("#rep-meta");
  box.classList.remove("hidden");
  box.innerHTML = `
    <div class="kv"><b>EXPORTED</b><span>${esc(d.exported_at)}</span></div>
    <div class="kv"><b>BY</b><span>${esc(d.exported_by?.username)} (${esc(d.exported_by?.role)})</span></div>
    <div class="kv"><b>SIGNATURE</b><span>${esc(d.signature?.alg)} · key ${esc(d.signature?.key_id)}</span></div>
    <div class="kv"><b>DIGEST</b><span>${esc(d.signature?.value?.slice(0, 32))}…</span></div>
    <div class="kv"><b>EVENTS / CASES / EVIDENCE</b><span>${d.payload?.events?.length ?? "?"} / ${d.payload?.cases?.length ?? "?"} / ${d.payload?.evidence?.length ?? "?"}</span></div>
    <div class="kv"><b>CHAIN</b><span>${d.payload?.chain_valid ? "VALID ✔" : "BROKEN ✘"}</span></div>`;
}

async function printReport() {
  try {
    const d = await api("/report");           // fresh export → includes latest events
    state.lastReport = d;
    showReportMeta(d);
    buildPrintSheet(d);
    setTimeout(() => window.print(), 60);
  } catch (e) { toast(e.message, "error"); }
}

function buildPrintSheet(d) {
  const p = d.payload || {};
  const rows = (arr, cols) => arr.map((r) => "<tr>" + cols.map((c) => `<td>${esc(r[c[0]] ?? "")}</td>`).join("") + "</tr>").join("");
  $("#print-sheet").innerHTML = `
    <h1>TRACEVAULT — FORENSIC CHAIN-OF-CUSTODY REPORT</h1>
    <div class="meta">
      schema ${esc(d.schema)} · app ${esc(d.application)} v${esc(d.version)} ·
      exported ${esc(d.exported_at)} by ${esc(d.exported_by?.username)} (${esc(d.exported_by?.role)})<br>
      cases ${p.stats?.cases_total ?? "?"} · evidence ${p.stats?.evidence_total ?? "?"} ·
      intact ${p.stats?.intact ?? "?"} · tampered ${p.stats?.tampered ?? "?"} ·
      transfers ${p.stats?.transfers ?? "?"} · alerts ${p.stats?.security_alerts ?? "?"} ·
      audit chain ${p.chain_valid ? "VALID" : "BROKEN"} (${p.chain_checked} events)
    </div>
    <h2>CASE REGISTRY</h2>
    <table><tr><th>ID</th><th>Title</th><th>Incident</th><th>Status</th><th>Lead</th><th>Opened</th></tr>
      ${rows(p.cases || [], [["id"], ["title"], ["incident"], ["status"], ["lead"], ["created"]])}</table>
    <h2>EVIDENCE METADATA</h2>
    <table><tr><th>ID</th><th>Name</th><th>Case</th><th>State</th><th>Bytes</th><th>Entropy</th><th>SHA-256</th><th>Custodian</th></tr>
      ${rows(p.evidence || [], [["id"], ["name"], ["case_id"], ["status"], ["bytes"], ["entropy"], ["baseline"], ["custodian"]])}</table>
    <h2>AUDIT LEDGER (${(p.events || []).length} events)</h2>
    <table><tr><th>#</th><th>UTC</th><th>Event</th><th>Actor</th><th>Target</th><th>Reason</th><th>Hash</th></tr>
      ${(p.events || []).map((e) => `<tr><td>${e.id}</td><td>${esc(e.ts)}</td><td>${esc(e.action)}</td>
        <td>${esc(e.actor)}</td><td>${esc(e.target)}</td><td>${esc(e.reason)}</td>
        <td>${esc(e.hash.slice(0, 16))}…</td></tr>`).join("")}</table>
    <div class="sig">
      <b>SIGNATURE</b> — ${esc(d.signature?.alg)} · key_id ${esc(d.signature?.key_id)}<br>
      value: ${esc(d.signature?.value)}<br>
      ${esc(d.signature?.covers)}<br>
      verify: POST /api/report/verify with this JSON — any modification is rejected.
    </div>`;
}

async function verifyReportFile() {
  if (!state.repFile) { toast("Select an exported report file first", "warn"); return; }
  try {
    const text = await state.repFile.text();
    let parsed;
    try { parsed = JSON.parse(text); } catch { throw new Error("File is not valid JSON"); }
    const d = await api("/report/verify", { method: "POST", body: parsed });
    renderVerifyResult("#rep-verify-result", d);
    toast(d.valid ? `Report signature verified${d.case_id ? ` — case ${d.case_id}` : ""}`
      : "Report rejected — tampered or foreign key", d.valid ? "success" : "error", "SIGNATURE");
  } catch (e) { toast(e.message, "error"); }
}

/* ------------------------------ users --------------------------------- */
async function loadUsers() {
  const rows = await api("/users");
  $("#users-table tbody").innerHTML = rows.map((u) => `
    <tr><td class="t-title">${esc(u.name)}</td>
      <td><span class="badge ${u.role === "ADMIN" ? "bad" : u.role === "INVESTIGATOR" ? "info" : "mute"}">${esc(u.role)}</span></td>
      <td>${esc(fmtTsShort(u.created))}</td></tr>`).join("");
}

/* ------------------------------ step-up re-auth ------------------------ */
function promptStepUp(reason) {
  if (state.stepUpResolve) return state.stepUpPromise || Promise.resolve(false);
  state.stepUpPromise = new Promise((resolve) => { state.stepUpResolve = resolve; });
  openModal("🔒 STEP-UP RE-AUTHENTICATION", `
    <p class="hint" style="margin:0 0 12px">${esc(reason || "Fresh credentials required.")}
      Confirm your identity with your password${state.user?.twofa ? " and a live 6-digit TOTP code" : ""}
      before this privileged action is allowed.</p>
    <form id="stepup-form">
      <label class="field"><span class="field-label">PASSWORD</span>
        <input id="su-pass" type="password" maxlength="256" required autocomplete="current-password" placeholder="••••••••••••"></label>
      ${state.user?.twofa ? `
      <label class="field"><span class="field-label">TOTP CODE (6 DIGITS)</span>
        <input id="su-code" maxlength="20" required autocomplete="one-time-code" placeholder="123456"></label>` : ""}
      <div id="su-error" class="form-error hidden"></div>
      <div class="row-actions" style="padding:4px 0 0">
        <button class="btn primary" type="submit" id="su-go"><svg><use href="#ic-key"></use></svg>CONFIRM & CONTINUE</button>
        <button class="btn ghost" type="button" id="su-cancel">CANCEL</button>
      </div>
    </form>`);
  const done = (ok, msg) => {
    const r = state.stepUpResolve;
    state.stepUpResolve = null; state.stepUpPromise = null;
    closeModal();
    if (ok) toast(msg || "Step-up verified — retrying action", "success", "STEP-UP");
    resolve_(r, ok);
  };
  const resolve_ = (r, ok) => { if (r) r(ok); };
  $("#su-cancel").onclick = () => done(false);
  $("#stepup-form").onsubmit = async (e) => {
    e.preventDefault();
    const go = $("#su-go");
    go.disabled = true; go.textContent = "VERIFYING…";
    $("#su-error").classList.add("hidden");
    try {
      const d = await api("/auth/step-up", {
        method: "POST",
        body: { password: $("#su-pass").value, code: $("#su-code")?.value || "" },
      });
      state.user = { ...state.user, step_up: true };
      done(true, `Access granted for ${Math.round((d.valid_for_seconds || 300) / 60)} min`);
    } catch (err) {
      const box = $("#su-error");
      box.textContent = err.message; box.classList.remove("hidden");
      go.disabled = false; go.textContent = "CONFIRM & CONTINUE";
      $("#su-pass")?.select();
    }
  };
  return state.stepUpPromise;
}

/* ------------------------------ security center ----------------------- */
async function loadSecurity() {
  await Promise.all([render2faPanel(), renderStepupPanel(), renderSessions()]);
}

async function renderStepupPanel() {
  const box = $("#sec-stepup-body");
  try {
    const me = await api("/me");
    box.innerHTML = `
      <p class="hint" style="margin-top:0">Destructive &amp; privileged operations demand a <b>fresh re-authentication</b>
        (password + TOTP) before execution — zero-trust step-up. Covered:
        delete case · delete evidence · create/update user (role &amp; password reset) · force-logout sessions.</p>
      <div class="verify-result ${me.step_up ? "ok" : ""}" style="margin:0 0 10px;${me.step_up ? "" : "border-color:var(--line-2);color:var(--muted)"}">
        ${me.step_up ? "✔ STEP-UP ACTIVE — privileged actions allowed for now" : "○ STEP-UP NOT ACTIVE — next privileged action will challenge you"}
        <span class="vr-detail">window: ${Math.round((me.ttl_hours || 24))}h session TTL · step-up valid 5 minutes after each challenge</span></div>
      <div class="row-actions" style="padding:0">
        <button class="btn ${me.step_up ? "ghost" : "primary"}" id="su-grant"><svg><use href="#ic-key"></use></svg>${me.step_up ? "RE-VERIFY NOW" : "GRANT STEP-UP NOW"}</button>
      </div>`;
    $("#su-grant").onclick = async () => {
      const ok = await promptStepUp("Manual step-up verification from Security Center.");
      if (ok) renderStepupPanel();
    };
  } catch (e) { box.innerHTML = `<p class="hint">${esc(e.message)}</p>`; }
}

async function render2faPanel() {
  const box = $("#sec-2fa-body");
  try {
    const s = await api("/auth/2fa/status");
    if (!s.enabled) {
      box.innerHTML = `
        <p class="hint">Two-factor authentication is <b class="danger-text">NOT ENABLED</b> for your admin account.
        Enrolling adds a TOTP requirement to every admin sign-in plus backup recovery codes.</p>
        <div class="row-actions" style="padding:4px 0 0">
          <button class="btn primary" id="twofa-setup"><svg><use href="#ic-lock"></use></svg>SET UP 2FA</button>
        </div>
        <div id="twofa-enroll" class="hidden"></div>`;
      $("#twofa-setup").onclick = start2faSetup;
      return;
    }
    box.innerHTML = `
      <div class="verify-result ok" style="margin:0 0 10px">✔ TWO-FACTOR ENABLED — TOTP required at every admin login
        <span class="vr-detail">backup recovery codes remaining: <b>${s.recovery_remaining ?? "?"}</b> · codes are single-use</span></div>
      <div class="row-actions" style="padding:0">
        <button class="btn danger" id="twofa-disable">DISABLE 2FA</button>
        <span class="match-hint">lost your codes? disable → set up again to issue new ones</span>
      </div>
      <div id="twofa-dis-box"></div>`;
      $("#twofa-disable").onclick = () => {
        $("#twofa-dis-box").innerHTML = `
          <form id="twofa-dis-form" style="margin-top:10px;padding-top:10px;border-top:1px dashed var(--line-2)">
            <div class="modal-grid">
              <label class="field"><span class="field-label">PASSWORD</span>
                <input id="td-pass" type="password" required autocomplete="current-password"></label>
              <label class="field"><span class="field-label">TOTP / BACKUP CODE</span>
                <input id="td-code" maxlength="20" required placeholder="123456"></label>
            </div>
            <div id="td-error" class="form-error hidden"></div>
            <div class="row-actions" style="padding:6px 0 0">
              <button class="btn danger" type="submit">CONFIRM DISABLE</button>
              <button class="btn ghost" type="button" id="td-cancel">KEEP 2FA</button>
            </div>
          </form>`;
        $("#td-cancel").onclick = () => { $("#twofa-dis-box").innerHTML = ""; };
        $("#twofa-dis-form").onsubmit = async (e) => {
          e.preventDefault();
          try {
            await api("/admin/2fa/disable", { method: "POST",
              body: { password: $("#td-pass").value, code: $("#td-code").value } });
            state.user = { ...state.user, twofa: false };
            toast("Two-factor authentication disabled", "warn", "2FA DISABLED");
            render2faPanel();
          } catch (err) {
            const b = $("#td-error"); b.textContent = err.message; b.classList.remove("hidden");
          }
        };
      };
  } catch (e) { box.innerHTML = `<p class="hint">${esc(e.message)}</p>`; }
}

async function start2faSetup() {
  try {
    const d = await api("/admin/2fa/setup");
    const box = $("#twofa-enroll") || (() => { const b = document.createElement("div"); b.id = "twofa-enroll"; $("#sec-2fa-body").appendChild(b); return b; })();
    box.classList.remove("hidden");
    box.innerHTML = `
      <div class="enroll-grid">
        <div class="qr-box"><img src="${esc(d.qr)}" alt="TOTP QR code"></div>
        <div class="enroll-meta">
          <p class="hint" style="margin-top:0">Scan with Google Authenticator / Authy / 1Password, or enter the secret manually, then confirm with a live code.</p>
          <div class="mkv"><b>SECRET</b><span class="hash-cell" data-copy="${esc(d.secret)}">${esc(d.secret)}</span></div>
          <label class="field" style="margin-top:8px"><span class="field-label">CONFIRM 6-DIGIT CODE</span>
            <input id="twofa-confirm" maxlength="6" placeholder="123456" autocomplete="one-time-code"></label>
          <div id="twofa-confirm-err" class="form-error hidden"></div>
          <div class="row-actions" style="padding:2px 0 0">
            <button class="btn primary" id="twofa-enable">ENABLE TWO-FACTOR</button>
            <button class="btn ghost" id="twofa-cancel">CANCEL</button>
          </div>
        </div>
      </div>
      <div id="twofa-codes" class="hidden"></div>`;
    $$("#sec-2fa-body .hash-cell[data-copy]").forEach((el) => el.onclick = async () => {
      try { await navigator.clipboard.writeText(el.dataset.copy); toast("Secret copied", "success", "CLIPBOARD"); } catch {}
    });
    $("#twofa-cancel").onclick = () => box.classList.add("hidden");
    $("#twofa-enable").onclick = async () => {
      const code = $("#twofa-confirm").value.trim();
      if (!/^\d{6}$/.test(code)) { toast("Enter the 6-digit code from your app", "warn"); return; }
      try {
        const r = await api("/admin/2fa/enable", { method: "POST", body: { code } });
        $("#twofa-codes").classList.remove("hidden");
        $("#twofa-codes").innerHTML = `
          <div class="verify-result ok" style="margin-top:12px">✔ TWO-FACTOR ENABLED — store these single-use backup codes now
            <span class="vr-detail">shown once only · each code works one time if you lose your device</span></div>
          <div class="backup-grid">${(r.backup_codes || []).map((c) => `<code>${esc(c)}</code>`).join("")}</div>
          <div class="row-actions" style="padding:8px 0 0">
            <button class="btn ghost" id="codes-copy"><svg><use href="#ic-file"></use></svg>COPY ALL</button>
            <button class="btn ghost" id="codes-dl"><svg><use href="#ic-download"></use></svg>DOWNLOAD .TXT</button>
            <button class="btn primary" id="codes-done">I'VE SAVED THEM — DONE</button>
          </div>`;
        $("#codes-copy").onclick = async () => {
          try { await navigator.clipboard.writeText((r.backup_codes || []).join("\n")); toast("Backup codes copied", "success", "CLIPBOARD"); } catch {}
        };
        $("#codes-dl").onclick = () => {
          const blob = new Blob([`TraceVault backup recovery codes — ${new Date().toISOString()}\n` +
            (r.backup_codes || []).join("\n") + "\n"], { type: "text/plain" });
          const a = document.createElement("a");
          a.href = URL.createObjectURL(blob); a.download = "tracevault-backup-codes.txt";
          document.body.appendChild(a); a.click(); a.remove();
        };
        $("#codes-done").onclick = () => { render2faPanel(); };
        state.user = { ...state.user, twofa: true };
        toast("2FA enabled — 10 backup codes issued", "success", "2FA ENABLED");
      } catch (err) {
        const b = $("#twofa-confirm-err"); b.textContent = err.message; b.classList.remove("hidden");
      }
    };
    box.scrollIntoView({ behavior: "smooth", block: "nearest" });
    $("#twofa-confirm")?.focus();
  } catch (e) { toast(e.message, "error"); }
}

async function renderSessions() {
  const tbody = $("#sessions-table tbody");
  try {
    const d = await api("/admin/sessions");
    tbody.innerHTML = d.sessions.length ? d.sessions.map((s) => `
      <tr data-digest="${esc(s.digest)}">
        <td><div class="t-title">${esc(s.username)} <span class="badge ${s.role === "ADMIN" ? "bad" : s.role === "INVESTIGATOR" ? "info" : "mute"}">${esc(s.role)}</span>${s.current ? ' <span class="badge ok">THIS DEVICE</span>' : ""}</div>
          <div class="t-sub">${esc(s.user_agent)}</div></td>
        <td class="mono-id">${esc(s.ip)}</td>
        <td style="font-size:11px">${esc(fmtTs(s.created))}</td>
        <td style="font-size:11px">${esc(fmtTs(Number(s.expires) > 1e12 ? new Date(Number(s.expires)).toISOString() : new Date(Number(s.expires) * 1000).toISOString()))}</td>
        <td>${s.step_up_active ? '<span class="badge ok">STEP-UP ACTIVE</span>' : '<span class="badge mute">STANDARD</span>'}</td>
        <td class="act">${s.current ? '<span class="match-hint">current session</span>'
          : `<button class="btn danger sm" data-act="revoke"><svg><use href="#ic-logout"></use></svg>FORCE LOGOUT</button>`}</td>
      </tr>`).join("")
      : `<tr><td colspan="6" class="empty">NO ACTIVE SESSIONS</td></tr>`;
    $("#sessions-count").textContent = `${d.total} ACTIVE SESSION(S) // ${esc(d.note || "")}`;
    tbody.onclick = async (ev) => {
      const btn = ev.target.closest("[data-act='revoke']");
      const digest = ev.target.closest("tr")?.dataset.digest;
      if (!btn || !digest) return;
      const row = btn.closest("tr");
      const who = row.querySelector(".t-title")?.textContent.trim() || "session";
      if (!confirm(`Force logout ${who}? Their session is revoked immediately (step-up required).`)) return;
      try {
        await api("/admin/sessions/revoke", { method: "POST", body: { digest } });
        toast("Session force-logged-out", "success", "FORCE LOGOUT");
        renderSessions();
      } catch (e) { toast(e.message, "error"); }
    };
  } catch (e) { tbody.innerHTML = `<tr><td colspan="6" class="empty">${esc(e.message)}</td></tr>`; }
}

/* ------------------------------ report view --------------------------- */
async function loadReportView() {
  try {
    if (!state.caseOptionsCache) {
      const d = await api("/cases");
      state.caseOptionsCache = d.cases;
      const sel = $("#rep-case"), cur = sel.value;
      sel.innerHTML = `<option value="">— SELECT A CASE —</option>` +
        d.cases.map((c) => `<option value="${esc(c.id)}">${esc(c.id)} — ${esc(c.title)}</option>`).join("");
      sel.value = cur;
    }
  } catch {}
  loadReportHistory();
}

async function loadReportHistory() {
  try {
    const d = await api("/reports");
    $("#rep-history tbody").innerHTML = d.reports.length ? d.reports.map((r) => `
      <tr data-rid="${esc(r.report_id)}" data-case="${esc(r.case_id || "")}">
        <td><span class="hash-cell" data-copy="${esc(r.report_id)}" title="Click to copy">${esc(r.report_id.slice(0, 16))}…</span></td>
        <td><span class="badge ${r.kind === "case" ? "info" : "purple"}">${esc(r.kind)}</span></td>
        <td>${r.case_id ? `<span class="mono-id">${esc(r.case_id)}</span>` : "—"}</td>
        <td style="font-size:11px">${esc(fmtTs(r.generated_at))}</td>
        <td class="act"><button class="btn ghost sm" data-act="verify">VERIFY</button></td>
      </tr>`).join("")
      : `<tr><td colspan="5" class="empty">NO REPORTS GENERATED YET</td></tr>`;
    $("#rep-history tbody").onclick = async (ev) => {
      const tr = ev.target.closest("tr[data-rid]");
      if (!tr) return;
      const copy = ev.target.closest(".hash-cell[data-copy]");
      if (copy) { try { await navigator.clipboard.writeText(copy.dataset.copy); toast("Report ID copied", "success", "CLIPBOARD"); } catch {} return; }
      if (ev.target.closest("[data-act='verify']")) {
        $("#rep-rid").value = tr.dataset.rid;
        verifyByReportId();
      }
    };
  } catch (e) { /* silent — history is non-critical */ }
}

function renderVerifyResult(sel, d) {
  const box = $(sel);
  const kind = d.kind === "case" ? "CASE REPORT" : "GLOBAL REPORT";
  box.innerHTML = `<div class="verify-result ${d.valid ? "ok" : "bad"}" style="margin-top:12px">
    ${d.valid ? `✔ VALID — ${kind} AUTHENTIC & UNMODIFIED` : `✘ INVALID — ${esc(d.reason)}`}
    <span class="vr-detail">report_id <b>${esc(d.report_id || "—")}</b>${d.case_id
      ? ` · belongs to case <b style="color:var(--accent)">${esc(d.case_id)}</b> — ${esc(d.case_title || "")}` : ""}
      · integrity: chain ${d.integrity?.audit_chain_valid ? "VALID ✔" : "—"}${d.integrity?.evidence_total != null ? ` · ${d.integrity.evidence_total} evidence item(s), ${d.integrity.tampered ?? 0} tampered` : ""}
      ${d.case_exists === false ? " · ⚠ case no longer exists in registry" : ""}
      <br>signed by ${esc(d.signed_by?.username || "?")} at ${esc(d.exported_at || "?")} · key ${esc(d.provided_key_id || "?")} (server ${esc(d.expected_key_id || "?")}) · verified by ${esc(d.verified_by || "?")}</span></div>`;
}

async function generateCaseReport(caseId, { download = true } = {}) {
  const d = await api(`/reports/case/${encodeURIComponent(caseId)}`);
  state.lastCaseReport = d;
  const box = $("#rep-case-meta");
  if (box) {
    box.classList.remove("hidden");
    box.innerHTML = `
      <div class="kv"><b>REPORT ID</b><span class="hash-cell" data-copy="${esc(d.report_id)}">${esc(d.report_id)}</span></div>
      <div class="kv"><b>CASE</b><span>${esc(d.payload?.case_header?.case_id)} — ${esc(d.payload?.case_header?.title)}</span></div>
      <div class="kv"><b>GENERATED</b><span>${esc(d.exported_at)} by ${esc(d.exported_by?.username)}</span></div>
      <div class="kv"><b>SECTIONS</b><span>header · summary · inventory (${d.payload?.evidence_inventory?.length ?? 0}) · custody (${d.payload?.custody_timeline?.length ?? 0}) · integrity · IOC/threats (${d.payload?.ioc_threat_intel?.linked_historical_threats?.length ?? 0} linked) · sign-off</span></div>
      <div class="kv"><b>SIGNATURE</b><span>${esc(d.signature?.alg)} · key ${esc(d.signature?.key_id)}</span></div>`;
    $$("#rep-case-meta .hash-cell[data-copy]").forEach((el) => el.onclick = async () => {
      try { await navigator.clipboard.writeText(el.dataset.copy); toast("Report ID copied", "success", "CLIPBOARD"); } catch {}
    });
  }
  if (download) {
    const blob = new Blob([JSON.stringify(d, null, 2)], { type: "application/json" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `tracevault-case-${caseId}-${(d.exported_at || "").replace(/[:]/g, "")}.json`;
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 4000);
  }
  toast(`Case report signed — Report ID ${d.report_id.slice(0, 16)}…`, "success", "CASE REPORT");
  return d;
}

async function openCaseReportHtml(caseId) {
  try {
    const res = await fetch(`/api/reports/case/${encodeURIComponent(caseId)}/html`, {
      headers: store.get() ? { Authorization: "Bearer " + store.get() } : {},
      credentials: "include",
    });
    if (!res.ok) throw new Error(`Report fetch failed (HTTP ${res.status})`);
    const html = await res.text();
    const url = URL.createObjectURL(new Blob([html], { type: "text/html" }));
    const w = window.open(url, "_blank");
    if (!w) { toast("Popup blocked — allow popups for this site", "warn"); }
    setTimeout(() => URL.revokeObjectURL(url), 60000);
  } catch (e) { toast(e.message, "error"); }
}

async function verifyByReportId() {
  const rid = $("#rep-rid").value.trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(rid)) { toast("Report ID must be 64 hex characters", "warn"); return; }
  try {
    const d = await api("/report/verify", { method: "POST", body: { report_id: rid } });
    renderVerifyResult("#rep-rid-result", d);
    toast(d.valid ? `VALID — ${d.case_id || "global report"}` : "Report INVALID", d.valid ? "success" : "error", "VERIFY");
  } catch (e) {
    $("#rep-rid-result").innerHTML = `<div class="verify-result bad" style="margin-top:12px">✘ ${esc(e.message)}</div>`;
    toast(e.message, "error", "VERIFY");
  }
}

/* ------------------------------ modal --------------------------------- */
function openModal(title, html) {
  $("#modal-title").innerHTML = title;
  $("#modal-body").innerHTML = html;
  $("#modal-backdrop").classList.remove("hidden");
  $$("#modal-body [data-close]").forEach((b) => b.onclick = closeModal);
  const first = $("#modal-body input:not([type=checkbox]), #modal-body textarea");
  if (first) setTimeout(() => first.focus(), 60);
}
function closeModal() {
  $("#modal-backdrop").classList.add("hidden");
  $("#modal-body").innerHTML = "";
  if (state.stepUpResolve) {            // Esc / backdrop close → resolve pending step-up as cancelled
    const r = state.stepUpResolve;
    state.stepUpResolve = null; state.stepUpPromise = null;
    r(false);
  }
}

/* ------------------------------ boot ---------------------------------- */
async function boot() {
  // ensure case options cache for register modal
  const loadCaseOptions = async () => {
    try { const d = await api("/cases"); state.caseOptionsCache = d.cases; } catch {}
  };
  state.loadCaseOptions = loadCaseOptions;

  $("#login-form").onsubmit = (e) => {
    e.preventDefault();
    const twoFaVisible = !$("#login-step-2fa").classList.contains("hidden");
    if (twoFaVisible) doLogin2fa($("#login-2fa-code").value.trim());
    else doLogin($("#login-user").value.trim(), $("#login-pass").value);
  };
  $("#login-2fa-back").onclick = () => { state.pending2fa = null; showLoginStep("pass"); $("#login-pass").focus(); };
  $$(".demo-btn").forEach((b) => b.onclick = () => {
    showLoginStep("pass");
    state.pending2fa = null;
    $("#login-user").value = b.dataset.user;
    $("#login-pass").value = b.dataset.pass;
    doLogin(b.dataset.user, b.dataset.pass);
  });

  $("#logout-btn").onclick = doLogout;
  $$(".nav-item").forEach((n) => n.onclick = () => showView(n.dataset.view));
  $("#bell-btn").onclick = () => showView("alerts");
  $("#chain-chip").onclick = async () => { await showView("audit"); verifyChainInteractive(); };
  $$("[data-goto]").forEach((b) => b.onclick = () => showView(b.dataset.goto));

  // overview quick actions
  $("#qa-new-case").onclick = () => { loadCaseOptions().then(openCaseCreate); };
  $("#qa-register").onclick = async () => { await loadCaseOptions(); openEvidenceRegister(); };
  $("#qa-compare").onclick = () => showView("comparator");
  $("#qa-export").onclick = downloadReport;
  $("#qa-verify-chain").onclick = async () => { await showView("audit"); verifyChainInteractive(); };

  // cases
  $("#case-search").oninput = debounce(loadCases, 300);
  $("#case-status-filter").onchange = loadCases;
  $("#cases-refresh").onclick = () => loadCases().then(() => toast("Case registry refreshed", "info"));
  $("#cases-new").onclick = async () => { await loadCaseOptions(); openCaseCreate(); };

  // evidence
  $("#ev-search").oninput = debounce(loadEvidence, 300);
  $("#ev-status-filter").onchange = loadEvidence;
  $("#ev-ioc-filter").onchange = loadEvidence;
  $("#ev-refresh").onclick = () => loadEvidence().then(() => toast("Evidence locker refreshed", "info"));
  $("#ev-register").onclick = async () => { await loadCaseOptions(); openEvidenceRegister(); };

  // comparator
  initComparator();

  // audit
  $("#audit-action-filter").onchange = loadAudit;
  $("#audit-actor").oninput = debounce(loadAudit, 300);
  $("#audit-target").oninput = debounce(loadAudit, 300);
  $("#audit-q").oninput = debounce(loadAudit, 300);
  $("#audit-limit").onchange = loadAudit;
  $("#audit-refresh").onclick = () => loadAudit().then(() => toast("Ledger reloaded", "info"));
  $("#audit-verify").onclick = verifyChainInteractive;

  // ioc
  $("#ioc-run").onclick = runIocCheck;
  $("#ioc-eicar").onclick = () => {
    $("#ioc-input").value =
      "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f\n" +
      "beacon from 185.220.101.1 to c2.example — operator ran mimikatz on lsass";
    runIocCheck();
  };
  $("#ioc-clear").onclick = () => { $("#ioc-input").value = ""; $("#ioc-result").innerHTML = ""; };
  $("#ioc-type-filter").onchange = loadIoc;
  $("#ioc-sev-filter").onchange = loadIoc;
  $("#ioc-status-filter").onchange = loadIoc;
  $("#ioc-source-filter").oninput = debounce(loadIoc, 300);
  $("#ioc-add").onclick = openIocAdd;
  $("#ioc-import").onclick = openIocImport;
  $("#ioc-export-json").onclick = () => exportIoc("json");
  $("#ioc-export-csv").onclick = () => exportIoc("csv");
  $("#ioc-rescan").onclick = (e) => rescanAllEvidence(e.currentTarget);

  // threat archive
  $("#threat-search").oninput = debounce(loadThreats, 300);
  $("#threat-cat-filter").onchange = loadThreats;
  $("#threats-refresh").onclick = () => loadThreats().then(() => toast("Archive refreshed", "info"));

  // security center (admin)
  $("#sessions-refresh").onclick = () => renderSessions().then(() => toast("Sessions refreshed", "info"));

  // alerts
  $("#alerts-refresh").onclick = () => loadAlerts().then(() => toast("Alert feed refreshed", "info"));
  $("#alert-filter").onchange = renderAlerts;
  $("#alert-q").oninput = debounce(renderAlerts, 250);

  // report
  $("#rep-download").onclick = downloadReport;
  $("#rep-print").onclick = printReport;
  $("#rep-file").onchange = (e) => {
    state.repFile = e.target.files[0] || null;
    $("#rep-file-label").textContent = state.repFile ? state.repFile.name : "Select an exported report file…";
    $("#rep-verify").disabled = !state.repFile;
    $("#rep-verify-result").innerHTML = "";
  };
  $("#rep-verify").onclick = verifyReportFile;
  $("#rep-case-download").onclick = async (e) => {
    const id = $("#rep-case").value;
    if (!id) { toast("Select a case first", "warn"); return; }
    const btn = e.currentTarget;
    btn.disabled = true;
    try { await generateCaseReport(id); } catch (err) { toast(err.message, "error"); }
    btn.disabled = false;
  };
  $("#rep-case-html").onclick = () => {
    const id = $("#rep-case").value;
    if (!id) { toast("Select a case first", "warn"); return; }
    openCaseReportHtml(id);
  };
  $("#rep-case").onchange = () => {
    $("#rep-case-meta").classList.add("hidden");
    $("#rep-case-meta").innerHTML = "";
  };
  $("#rep-verify-rid").onclick = verifyByReportId;
  $("#rep-history-refresh").onclick = () => loadReportHistory().then(() => toast("History refreshed", "info"));

  // users
  $("#users-refresh").onclick = () => loadUsers().then(() => toast("Directory refreshed", "info"));
  $("#user-form").onsubmit = async (e) => {
    e.preventDefault();
    try {
      const d = await api("/users", {
        method: "POST",
        body: {
          username: $("#u-name").value.trim(),
          password: $("#u-pass").value,
          role: $("#u-role").value,
        },
      });
      toast(d.created ? `User ${$("#u-name").value} created` :
        `User updated${d.sessions_revoked ? ` — ${d.sessions_revoked} session(s) revoked` : ""}`,
        "success", "USER SAVED");
      $("#u-pass").value = "";
      loadUsers();
    } catch (err) { toast(err.message, "error"); }
  };

  // modal close
  $("#modal-close").onclick = closeModal;
  $("#modal-backdrop").onclick = (e) => { if (e.target === $("#modal-backdrop")) closeModal(); };
  document.addEventListener("keydown", (e) => { if (e.key === "Escape") closeModal(); });

  // session restore — survives reloads via cookie or stored token
  const restored = await restoreSession();
  if (!restored) $("#login-view").classList.remove("hidden");
}

document.addEventListener("DOMContentLoaded", boot);
