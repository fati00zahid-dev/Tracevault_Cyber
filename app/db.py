"""SQLite storage: connections, structured schema, transactions and demo seed.

The audit table is append-only and tamper-evident: SQLite triggers reject
ordinary UPDATE/DELETE statements, and every event is hash-chained
(prev_hash -> hash) over a canonical JSON encoding of its fields.
"""
from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

from app.config import DATA_DIR, cfg

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    name     TEXT PRIMARY KEY,
    role     TEXT NOT NULL CHECK (role IN ('ADMIN','INVESTIGATOR','VIEWER')),
    digest   TEXT NOT NULL,
    created  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    token_digest TEXT PRIMARY KEY,
    name         TEXT NOT NULL REFERENCES users(name) ON DELETE CASCADE,
    created      TEXT NOT NULL,
    expires      INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires);

CREATE TABLE IF NOT EXISTS login_attempts (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL,
    ip       TEXT NOT NULL,
    ts       INTEGER NOT NULL,
    success  INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_login_attempts_user ON login_attempts(username, ts);

CREATE TABLE IF NOT EXISTS cases (
    id       TEXT PRIMARY KEY,
    title    TEXT NOT NULL,
    incident TEXT NOT NULL,
    status   TEXT NOT NULL CHECK (status IN ('OPEN','UNDER_INVESTIGATION','CLOSED')),
    lead     TEXT NOT NULL,
    summary  TEXT NOT NULL,
    created  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS evidence (
    id          TEXT PRIMARY KEY,
    case_id     TEXT NOT NULL REFERENCES cases(id),
    name        TEXT NOT NULL,
    kind        TEXT NOT NULL,
    mime        TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    custodian   TEXT NOT NULL,
    baseline    TEXT NOT NULL,
    status      TEXT NOT NULL DEFAULT 'UNVERIFIED',
    registered  TEXT NOT NULL,
    verified    TEXT NOT NULL DEFAULT '',
    observed    TEXT NOT NULL DEFAULT '',
    bytes       INTEGER NOT NULL,
    entropy     REAL NOT NULL,
    encrypted   INTEGER NOT NULL DEFAULT 0,
    ioc_flag    INTEGER NOT NULL DEFAULT 0,
    ioc_matches TEXT NOT NULL DEFAULT '[]',
    payload     BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_evidence_case ON evidence(case_id);

CREATE TABLE IF NOT EXISTS audit (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    ts                 TEXT NOT NULL,
    action             TEXT NOT NULL,
    actor              TEXT NOT NULL,
    role               TEXT NOT NULL,
    target             TEXT NOT NULL,
    reason             TEXT NOT NULL DEFAULT '',
    previous_custodian TEXT NOT NULL DEFAULT '',
    new_custodian      TEXT NOT NULL DEFAULT '',
    detail             TEXT NOT NULL DEFAULT '',
    prev_hash          TEXT NOT NULL,
    hash               TEXT NOT NULL
);

-- Append-only: the ledger can never be edited or deleted through the API.
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit
BEGIN SELECT RAISE(ABORT, 'append-only audit'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit
BEGIN SELECT RAISE(ABORT, 'append-only audit'); END;

-- ===== Advanced features (2FA / sessions / reports / threats / IOC DB) =====
CREATE TABLE IF NOT EXISTS login_history (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    username   TEXT NOT NULL,
    ip         TEXT NOT NULL DEFAULT '',
    user_agent TEXT NOT NULL DEFAULT '',
    ts         INTEGER NOT NULL,
    success    INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS idx_login_history_user ON login_history(username, ts);

CREATE TABLE IF NOT EXISTS twofa_attempts (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL,
    ts       INTEGER NOT NULL,
    success  INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_twofa_attempts_user ON twofa_attempts(username, ts);

CREATE TABLE IF NOT EXISTS pending_2fa (
    token_digest TEXT PRIMARY KEY,
    username     TEXT NOT NULL,
    ip           TEXT NOT NULL DEFAULT '',
    user_agent   TEXT NOT NULL DEFAULT '',
    created      INTEGER NOT NULL,
    expires      INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS reports (
    report_id    TEXT PRIMARY KEY,
    kind         TEXT NOT NULL CHECK (kind IN ('global','case')),
    case_id      TEXT NOT NULL DEFAULT '',
    generated_by TEXT NOT NULL,
    generated_at TEXT NOT NULL,
    body         TEXT NOT NULL,
    signature    TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_reports_case ON reports(case_id);

CREATE TABLE IF NOT EXISTS threats (
    id       TEXT PRIMARY KEY,
    name     TEXT NOT NULL,
    year     INTEGER NOT NULL,
    category TEXT NOT NULL,
    actor    TEXT NOT NULL,
    vector   TEXT NOT NULL,
    sector   TEXT NOT NULL,
    summary  TEXT NOT NULL,
    iocs     TEXT NOT NULL,
    lessons  TEXT NOT NULL,
    mitre    TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS case_threats (
    case_id   TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
    threat_id TEXT NOT NULL REFERENCES threats(id) ON DELETE CASCADE,
    linked_by TEXT NOT NULL,
    note      TEXT NOT NULL DEFAULT '',
    created   TEXT NOT NULL,
    PRIMARY KEY (case_id, threat_id)
);

CREATE TABLE IF NOT EXISTS iocs (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    ioc_type TEXT NOT NULL,
    value    TEXT NOT NULL,
    label    TEXT NOT NULL DEFAULT '',
    severity TEXT NOT NULL DEFAULT 'medium',
    source   TEXT NOT NULL DEFAULT 'custom',
    note     TEXT NOT NULL DEFAULT '',
    mitre    TEXT NOT NULL DEFAULT '',
    enabled  INTEGER NOT NULL DEFAULT 1,
    builtin  INTEGER NOT NULL DEFAULT 0,
    created  TEXT NOT NULL,
    UNIQUE (ioc_type, value)
);
"""


def connect() -> sqlite3.Connection:
    cfg.db_path.parent.mkdir(parents=True, exist_ok=True)
    # isolation_level=None -> autocommit per statement; explicit BEGIN IMMEDIATE
    # is used for transactions. check_same_thread=False: FastAPI runs sync deps
    # and routes in worker threads; each request still owns its own connection
    # and uses it strictly sequentially.
    conn = sqlite3.connect(str(cfg.db_path), isolation_level=None, timeout=15,
                           check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA busy_timeout = 15000")
    return conn


@contextmanager
def transaction(conn: sqlite3.Connection) -> Iterator[sqlite3.Connection]:
    """Explicit BEGIN IMMEDIATE transaction — business writes and their audit
    events commit together or roll back together."""
    conn.execute("BEGIN IMMEDIATE")
    try:
        yield conn
        conn.execute("COMMIT")
    except BaseException:
        conn.execute("ROLLBACK")
        raise


def query(conn: sqlite3.Connection, sql: str, args: tuple = ()) -> list[sqlite3.Row]:
    return list(conn.execute(sql, args))


def one(conn: sqlite3.Connection, sql: str, args: tuple = ()) -> sqlite3.Row | None:
    return conn.execute(sql, args).fetchone()


def _ensure_column(conn: sqlite3.Connection, table: str, column: str, decl: str) -> None:
    """Additive migration for databases created before a column existed."""
    cols = [r[1] for r in conn.execute(f"PRAGMA table_info({table})").fetchall()]
    if column not in cols:
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {decl}")


def _migrate(conn: sqlite3.Connection) -> None:
    _ensure_column(conn, "users", "totp_secret", "TEXT NOT NULL DEFAULT ''")
    _ensure_column(conn, "users", "totp_enabled", "INTEGER NOT NULL DEFAULT 0")
    _ensure_column(conn, "users", "recovery_codes", "TEXT NOT NULL DEFAULT '[]'")
    _ensure_column(conn, "sessions", "ip", "TEXT NOT NULL DEFAULT ''")
    _ensure_column(conn, "sessions", "user_agent", "TEXT NOT NULL DEFAULT ''")
    _ensure_column(conn, "sessions", "step_up_until", "INTEGER NOT NULL DEFAULT 0")


def seed_iocs(conn: sqlite3.Connection) -> int:
    """Upsert built-in indicators from data/ioc_watchlist.json (idempotent)."""
    import json as _json
    from app.security import utc_now
    path = DATA_DIR / "ioc_watchlist.json"
    try:
        data = _json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return 0
    n = 0
    for e in data.get("entries", []):
        cur = conn.execute(
            "INSERT INTO iocs(ioc_type, value, label, severity, source, note, mitre,"
            " enabled, builtin, created) VALUES (?,?,?,?,?,?,?,?,1,?)"
            " ON CONFLICT(ioc_type, value) DO UPDATE SET"
            " label=excluded.label, severity=excluded.severity, source=excluded.source,"
            " note=excluded.note, mitre=excluded.mitre"
            " WHERE iocs.builtin = 1",
            (e.get("type", ""), e.get("value", ""), e.get("label", ""),
             e.get("severity", "medium"), e.get("source", ""),
             e.get("note", ""), e.get("mitre", ""),
             0 if e.get("enabled") is False else 1, utc_now()),
        )
        n += cur.rowcount if cur.rowcount > 0 else 1
    return n


# Major historical cyber attacks — public knowledge, for education/correlation.
THREAT_SEED = [
    ("stuxnet", "Stuxnet", 2010, "Supply-chain sabotage / ICS worm", "Nation-state (reported: US/Israel)",
     "USB drive + Windows print/spooler zero-days → Siemens Step7 PLC logic rewrite",
     "Industrial control / nuclear enrichment (Natanz, Iran)",
     "First known public cyberweapon targeting physical industrial processes: a modular worm that "
     "hijacked Siemens PLC logic to sabotage centrifuge operation while reporting normal readings to operators.",
     "Siemens Step7 project files (*.s7p); malicious PLC blocks; WinCC/Step7 DLL hijacks (s7otbxdx.dll); "
     "4 zero-days (MS08-067, MS10-046/061/073); 3 stolen digital certificates from Realtek/JMicron.",
     "Air-gapped networks are not proof against removable media; code-signing certificates must be "
     "monitored for misuse; PLC logic needs independent integrity baselines.",
     "T1195.002, T1059.001, T1574.002"),
    ("wannacry", "WannaCry", 2017, "Ransomware / worm", "Lazarus Group (DPRK, reported)",
     "EternalBlue (MS17-010) SMB exploit, SMBv1 wormable propagation, double-extortion style lock",
     "150+ countries — hospitals (NHS), logistics, telecoms",
     "Wormable ransomware that spread with no user interaction via SMB, encrypting files with .WNCRY "
     "extension and demanding Bitcoin. Patched within hours by the accidental kill-switch domain.",
     "Files renamed *.WNCRY / *.wncry; IPC$ named pipes EternalBlue traffic on 445; kill-switch domain "
     "iuqerfsodp9ifjaposdfjhgosurijfaewrwergwea.com; service 'mssecsvc2.0'; file 'tasksche.exe'.",
     "Patch SMB/445 immediately; disable SMBv1; segment networks — wormable flaws cascade in hours.",
     "T1486, T1210, T1021.002, T1195.002"),
    ("notpetya", "NotPetya", 2017, "Destructive wiper disguised as ransomware", "Sandworm (GRU, reported)",
     "Supply chain: trojanized M.E.Doc update + EternalBlue + Mimikatz credential harvesting",
     "Global — Maersk, Merck, FedEx/TNT, hospitals (≈$10B damage)",
     "Not a recoverable ransomware: a destructive wiper that overwrote MBRs and encrypted files with a "
     "legitimate-looking update mechanism, masquerading as Petya. Wiped data even when keys were paid.",
     "Perfw.dat/Petya-like MBR wipe; RUNDLL32.exe execution from Temp; Mimikatz lsass dumps; "
     "SMB spread; scheduled task 'Dcom'; *.dll dropped in Temp named random 8 chars.",
     "Supply-chain trust must be verified; offline backups beat ransom; egress filtering limits worm spread.",
     "T1486, T1195.002, T1003.001, T1059.001"),
    ("solarwinds", "SolarWinds SUNBURST", 2020, "Supply-chain compromise", "APT29 / Cozy Bear (SVR, reported)",
     "Trojanized Orion software build → signed backdoor (SUNBURST) → hands-on-keyboard C2",
     "US government agencies + Fortune 500 (Microsoft, FireEye, CISA…)",
     "Attackers injected a backdoor into SolarWinds Orion build pipeline; signed updates delivered "
     "SUNBURST to ~18,000 organizations, of which ~100 were selectively pursued for espionage.",
     "OrionImprovementBusinessLayer.dll; delayed C2 to sunupdate.net-ish domains; "
     "TEARDROP/BURNDROP Cobalt Strike loaders; UTS0.exe named processes; dormant30+ days before beaconing.",
     "Build-pipeline integrity (SLSA-style); vendor EDR coverage; watch for 'trusted' binaries with "
     "unusual parent/child processes.",
     "T1195.002, T1071.001, T1059.001, T1573.002"),
    ("equifax", "Equifax Breach", 2017, "Web app exploitation / data theft", "China PLA MSS (charged)",
     "Unpatched Apache Struts CVE-2017-5638 RCE → web shell → database exfiltration",
     "Consumer credit bureau — 147M people's PII/SSN",
     "Attackers exploited a known-but-unpatched Struts flaw on a public dispute portal, dwelled ~76 days, "
     "and exfiltrated names, SSNs, DOBs and driver's licence data for 147 million people.",
     "ACUsearch.do / portal endpoints; web shells on dispute portal; traffic to unknown cloud storage; "
     "Struts OGNL payloads in POST bodies; expired SSL inventory (expired cert contributed).",
     "Patch SLAs measured in days; automated asset inventory; certificate/TLS hygiene; data minimisation.",
     "T1190, T1059.001, T1505.003, T1530"),
    ("log4shell", "Log4Shell (Log4j)", 2021, "Critical RCE in ubiquitous library", "Multiple (incl. Mirai/Kinsing crews)",
     "JNDI lookup in logged attacker strings → LDAP/RMI → remote class loading RCE (CVE-2021-44228)",
     "Everything running Log4j — Minecraft, iCloud, Steam, enterprise Java fleets",
     "A near-universal Java logging flaw allowing unauthenticated RCE simply by getting a string "
     "logged (chat, username, User-Agent). Exploitation began within hours of disclosure.",
     "jndi:ldap:// /jndi:rmi: payloads in any logged field; outbound LDAP from app servers; "
     "*.class loading from external hosts; Cobalt Strike/coin-miner follow-on beacons.",
     "SBOMs to know component exposure; egress controls on app servers; virtual-patch at WAF.",
     "T1190, T1059.001, T1203, T1071.001"),
    ("colonial", "Colonial Pipeline Ransomware", 2021, "Ransomware / critical infrastructure", "DarkSide (RaaS, Russia-linked)",
     "Compromised legacy VPN account (single factor) → ransomware on IT → operational shutdown",
     "US fuel pipeline (45% of East Coast fuel supply)",
     "Affiliates entered through one legacy VPN account without MFA, deployed ransomware on the IT "
     "network, and the company proactively shut down pipeline operations for 6 days.",
     "DarkSide ransomware encryptors; RMM tools on VPN-less accounts; unusual off-hours admin logins; "
     ".lock/unlock notes; large Bitcoin ransom wallet movements.",
     "MFA everywhere (especially legacy/remote access); asset/OT-IT segmentation; incident response "
     "retainers pre-negotiated.",
     "T1078, T1486, T1110, T1133"),
    ("target", "Target Breach", 2013, "Point-of-sale / supply chain", "Fin7-style crew (reported)",
     "Stolen HVAC vendor VPN creds → lateral movement → RAM-scraping malware on POS terminals → 40M cards",
     "US retail — 40M payment cards + 70M PII records",
     "Attackers used a third-party HVAC contractor's network access to reach POS systems, deploying "
     "memory-scraping malware that captured magnetic-stripe data at the point of sale.",
     "FOCUS1.exe / BlackPOS on POS; unusual RDP from vendor subnet; stolen creds in VPN logs; "
     "exfiltration spikes to non-US ASNs; vendor portal logins from foreign IPs.",
     "Third-party risk management; network segmentation for vendors; POS memory scraping detection.",
     "T1078.004, T1021.001, T1005, T1567.002"),
    ("yahoo", "Yahoo Data Breaches", "2013–2016", "Credential theft / state espionage", "APT28 / FSB (charged)",
     "Forged cookies (stolen code-signing key) + spearphish → account database access",
     "3 billion Yahoo accounts (largest breach on record)",
     "Two intrusions: 2013 compromise of all 3 billion accounts using a forged cookie signed with a "
     "stolen internal key, plus a 2014 breach disclosed in 2016 — both attributed to state actors.",
     "Forged Yahoo cookies bypassing password checks; account tool ('Yahoo Account Key'); "
     "webmail console access from unusual ASNs; state-linked infrastructure (APT28/FSB indicators).",
     "Rotate signing keys on compromise; enforce MFA; assume credential database loss at scale.",
     "T1078, T1556.001, T1098, T1585.001"),
    ("moveit", "MOVEit Transfer Breach", 2023, "Zero-day file transfer / supply chain", "Clop (FIN11, financially motivated)",
     "CVE-2023-34362 SQL injection in MOVEit Transfer → web shell → mass extortion of file contents",
     "2,500+ organizations — governments, banks, airlines (BBC, Shell, US DOE…)",
     "Clop exploited an unpatched SQLi flaw in Progress MOVEit Transfer, stealing files directly from "
     "the file-transfer platform and running a targeted mass-extortion campaign within days.",
     "MOVEitTransfer/app_web_<random>.aspx web shells; unexpected .aspx in transfer root; "
     "large outbound file downloads; Clop data-leak site postings; SQLi payloads in POST /moveit.",
     "Track N-day exposure of internet-facing transfer tools; apply vendor patches within 24-48h; "
     "monitor web roots for injected scripts.",
     "T1190, T1505.003, T1530, T1567.002"),
]


def seed_threats(conn: sqlite3.Connection) -> int:
    n = 0
    for (tid, name, year, category, actor, vector, sector, summary, iocs, lessons, mitre) in THREAT_SEED:
        cur = conn.execute(
            "INSERT OR IGNORE INTO threats(id, name, year, category, actor, vector, sector,"
            " summary, iocs, lessons, mitre) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (tid, name, year, category, actor, vector, sector, summary, iocs, lessons, mitre))
        n += cur.rowcount
    return n


def init_db() -> None:
    """Create the schema and seed demo accounts (and, with TRACEVAULT_DEMO=1,
    the fictional training cases / evidence). Idempotent."""
    from app import audit as audit_mod
    from app import security

    conn = connect()
    try:
        conn.execute("PRAGMA journal_mode = WAL")
        conn.executescript(SCHEMA)
        _migrate(conn)
        seed_iocs(conn)
        seed_threats(conn)

        if one(conn, "SELECT name FROM users LIMIT 1") is None:
            with transaction(conn):
                for username, role, password in (
                    ("admin", "ADMIN", "AdminDemo!2026"),
                    ("investigator", "INVESTIGATOR", "InvestigatorDemo!2026"),
                    ("viewer", "VIEWER", "ViewerDemo!2026"),
                ):
                    conn.execute(
                        "INSERT INTO users(name, role, digest, created) VALUES (?,?,?,?)",
                        (username, role, security.hash_password(password), security.utc_now()),
                    )
            if cfg.demo_seed:
                _seed_demo(conn, audit_mod, security)
    finally:
        conn.close()


# --------------------------------------------------------------------------
# Demo seed — fictional training data only.
# --------------------------------------------------------------------------
def _seed_demo(conn, audit_mod, security) -> None:
    if one(conn, "SELECT id FROM cases LIMIT 1") is not None:
        return

    now = security.utc_now()
    with transaction(conn):
        cases = [
            ("CASE-001", "Unauthorized Network Access", "Network Intrusion", "OPEN",
             "Maya Chen", "Fictional campus laboratory investigation for evidence handling and audit training."),
            ("CASE-002", "Compromised Endpoint Analysis", "Endpoint Forensics", "UNDER_INVESTIGATION",
             "Diego Ramirez", "Workstation suspected of credential-theft tooling; triage artifacts under review."),
            ("CASE-003", "Suspicious Email Campaign", "Phishing Investigation", "OPEN",
             "Priya Nair", "Spear-phishing wave targeting faculty mailboxes; gateway exports preserved."),
            ("CASE-004", "Research Archive Review", "Data Governance", "CLOSED",
             "Maya Chen", "Archive integrity review closed after manifest verification."),
        ]
        for cid, title, incident, status, lead, summary in cases:
            conn.execute(
                "INSERT INTO cases(id, title, incident, status, lead, summary, created) VALUES (?,?,?,?,?,?,?)",
                (cid, title, incident, status, lead, summary, now),
            )
            audit_mod.append(conn, "CREATED_CASE", "investigator", "INVESTIGATOR",
                             cid, "Opened training investigation")

        artifacts = [
            # id, case, name, kind, custodian, payload, encrypt, tamper, ioc, transfers
            ("EV-001", "CASE-001", "network_capture.pcap", "Network Capture", "Maya Chen",
             "TRACEVAULT fictional training artifact: network_capture.pcap\n"
             "PCAP-DETAILS: 1,482 frames / 5 flows / span 2026-03-02T09:14:00Z\n"
             "NOTE: synthetic payload for chain-of-custody training; not a real acquisition.\n", 0, 0, 0,
             [("Vault Operator", "Moved to sealed storage rack B")]),
            ("EV-002", "CASE-001", "auth_server_logs.txt", "Log Export", "Maya Chen",
             "TRACEVAULT fictional training artifact: auth_server_logs.txt\n"
             "2026-03-02T09:15:11Z authd: ACCEPT user=svc_backup src=10.4.2.19\n"
             "2026-03-02T09:16:02Z authd: ACCEPT user=jsmith src=10.4.2.44\n"
             "2026-03-02T09:17:44Z authd: FAIL  user=jsmith src=203.0.113.77 (5 failures)\n"
             "NOTE: synthetic payload for chain-of-custody training; not a real acquisition.\n", 0, 0, 0, []),
            ("EV-003", "CASE-002", "workstation_triage.json", "Triage Export", "Diego Ramirez",
             "TRACEVAULT fictional training artifact: workstation_triage.json\n"
             "{\n"
             "  \"host\": \"LAB-WS-014\",\n"
             "  \"os\": \"Windows 11 23H2\",\n"
             "  \"suspicious_tools\": [\"mimikatz\", \"procdump\"],\n"
             "  \"notes\": \"credential-dumping tooling referenced in autoruns; synthetic training data\"\n"
             "}\n", 0, 0, 1, []),
            ("EV-004", "CASE-003", "mail_gateway_export.eml", "Mail Export", "Priya Nair",
             "TRACEVAULT fictional training artifact: mail_gateway_export.eml\n"
             "From: it-helpdesk@fiictive-university.edu\n"
             "Subject: Action required: validate your mailbox\n"
             "X-Lab-Note: synthetic phishing sample for evidence-handling training.\n"
             "Body: click hxxp://phish.example/validate to keep your account active.\n", 1, 0, 1, []),
            ("EV-005", "CASE-002", "endpoint_inventory.csv", "Inventory", "Diego Ramirez",
             "TRACEVAULT fictional training artifact: endpoint_inventory.csv\n"
             "hostname,owner,os,last_seen\n"
             "LAB-WS-014,dramirez,Windows 11,2026-03-02\n"
             "LAB-WS-022,mchen,macOS 15,2026-03-01\n"
             "NOTE: synthetic payload for chain-of-custody training.\n", 0, 0, 0, []),
            ("EV-006", "CASE-004", "archive_manifest.txt", "Manifest", "Maya Chen",
             "TRACEVAULT fictional training artifact: archive_manifest.txt\n"
             "archive-2026-q1.tar.gz  entries=412  size=18.4MiB\n"
             "integrity: manifest verified at close of CASE-004\n"
             "NOTE: synthetic payload for chain-of-custody training.\n", 0, 0, 0, []),
            ("EV-007", "CASE-001", "firewall_events.txt", "Log Export", "Maya Chen",
             "TRACEVAULT fictional training artifact: firewall_events.txt\n"
             "2026-03-02T09:20:00Z FW DROP src=185.220.101.1 dst=10.4.2.19 proto=TCP dpt=4444\n"
             "2026-03-02T09:21:13Z FW DROP src=10.4.2.19 dst=185.220.101.1 proto=TCP sport=49152\n"
             "2026-03-02T09:22:41Z FW ALLOW src=10.4.2.44 dst=10.4.2.10 proto=TCP dpt=445\n"
             "NOTE: synthetic payload for chain-of-custody training; flagged by the local IOC watchlist.\n", 0, 0, 1, []),
            ("EV-008", "CASE-003", "mail_headers.txt", "Mail Export", "Priya Nair",
             "TRACEVAULT fictional training artifact: mail_headers.txt\n"
             "Received: from mail.fiictive-university.edu (10.4.9.2)\n"
             "DKIM-Signature: v=1; a=rsa-sha256; d=fiictive-university.edu;\n"
             "NOTE: synthetic payload for chain-of-custody training.\n", 0, 1, 0, []),
        ]

        for (eid, cid, name, kind, custodian, payload, encrypt, tamper, ioc, transfers) in artifacts:
            data = payload.encode("utf-8")
            baseline = security.sha256_hex(data)
            if tamper:
                data = (payload + "Simulated post-registration modification by unauthorized party\n").encode("utf-8")
            stored = security.aes_gcm_seal(cfg.evidence_aes_key, data) if encrypt else data
            status = "TAMPERED" if tamper else "INTACT"
            observed = security.sha256_hex(data)
            ioc_matches = []
            if ioc:
                from app import ioc as ioc_mod
                ioc_matches = ioc_mod.check_evidence(baseline, name, payload.encode("utf-8"))
            conn.execute(
                "INSERT INTO evidence(id, case_id, name, kind, mime, description, custodian, baseline,"
                " status, registered, verified, observed, bytes, entropy, encrypted, ioc_flag,"
                " ioc_matches, payload) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (eid, cid, name, kind, "text/plain",
                 "Synthetic payload; not a real acquisition.", custodian, baseline, status,
                 now, now, observed, len(payload.encode("utf-8")),
                 round(security.shannon_entropy(payload.encode("utf-8")), 4),
                 encrypt, 1 if ioc_matches else 0,
                 audit_mod.canonical(ioc_matches), stored),
            )
            audit_mod.append(conn, "REGISTERED_EVIDENCE", "investigator", "INVESTIGATOR", eid,
                             "Computed SHA-256 baseline; linked to " + cid)
            audit_mod.append(conn, "VERIFIED_INTEGRITY", "investigator", "INVESTIGATOR", eid,
                             status + " . SHA-256 observed: " + observed)
            if ioc_matches:
                audit_mod.append(conn, "IOC_MATCH", "system", "SYSTEM", eid,
                                 "Local IOC watchlist hit at registration",
                                 detail={"matches": ioc_matches})
            for new_custodian, reason in transfers:
                audit_mod.append(conn, "TRANSFERRED_CUSTODY", "investigator", "INVESTIGATOR", eid,
                                 reason, custodian, new_custodian)
                custodian = new_custodian
                conn.execute("UPDATE evidence SET custodian=? WHERE id=?", (new_custodian, eid))

        audit_mod.append(
            conn, "COMPARISON_RESULT", "investigator", "INVESTIGATOR", "EV-001 vs EV-007",
            "Baseline captured before firewall export review",
            detail={
                "baseline_sha256": security.sha256_hex(b"tracevault-baseline-sample"),
                "target_sha256": security.sha256_hex(b"tracevault-target-sample"),
                "verdict": "MISMATCH",
            },
        )
