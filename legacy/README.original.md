# TRACEVAULT

A fictional university training evidence locker. The HTTP server, REST API, authentication, SQLite storage, SHA-256 verification, and audit ledger are all **C++17**. The server also serves a dependency-free HTML/CSS/JavaScript frontend. No Node.js, Python, database daemon, or frontend build step is required.

## Build and run

On Debian/Ubuntu:

```sh
sudo apt-get install build-essential libsqlite3-dev libssl-dev
make
./tracevault
```

Run from the project directory and open **http://localhost:8080**. The server binds `0.0.0.0` for hosted previews; keep it on an isolated training network. `PORT=8090 TRACEVAULT_DB=/path/to/lab.db ./tracevault` overrides the port and database location. The default database is `tracevault.db`. On first run, the application seeds four fictional cases and eight synthetic artifacts, including one deliberately modified artifact. To start another clean lab, point `TRACEVAULT_DB` at a new filename.

| Username | Demo password | Permissions |
|---|---|---|
| `admin` | `AdminDemo!2026` | All investigator operations plus user management |
| `investigator` | `InvestigatorDemo!2026` | Create cases, register evidence, verify integrity, transfer custody, export reports |
| `viewer` | `ViewerDemo!2026` | Read-only case, evidence metadata, hashes, and ledger access |

The login screen and header role switcher authenticate against the real API. A viewer's reads create server-owned `VIEWED_RECORD` events; the viewer cannot write to records or directly edit the ledger. User role/password updates invalidate existing sessions for that account.

## Try the workflows

1. Sign in as Investigator, create a case, and register an artifact using a file or text payload. File uploads preserve exact bytes; the maximum artifact size is 10 MiB.
2. Inspect the artifact and click **Verify integrity**. New items are `UNVERIFIED` until their first check. The overview reflects the **last recorded verification**, not continuous monitoring.
3. Inspect `EV-008` (`mail_headers.txt`) and verify it to see the seeded `TAMPERED` result.
4. Transfer custody with a new custodian and reason. Inspect the chronological timeline for previous and new custodians, actor, role, UTC timestamp, and event hashes.
5. Export the JSON report from Custody Audit as Investigator or Admin. The report includes case records, evidence metadata and hashes, and the ledger, not the original artifact bytes.

## REST API

All paths are under `/api`. Authenticated calls use `Authorization: Bearer <token>`. POST bodies are JSON unless multipart is indicated. New cases and evidence return `201`. Unauthorized role operations return `403`; missing/expired sessions return `401`.

| Method and path | Purpose / request fields |
|---|---|
| `POST /login` | `username`, `password` → bearer token, role and username |
| `GET /me`, `POST /logout` | Inspect or revoke current session |
| `GET /overview` | Open case count, latest integrity counts, total evidence and audit events, recent activity |
| `GET /cases[?id=…]` | List or inspect a case |
| `POST /cases` | `title`, `incident`, `status` (`OPEN` default or `CLOSED`), `lead`, `summary` |
| `GET /evidence[?id=…]` | List or inspect artifact metadata, not raw bytes |
| `POST /evidence` | `case_id`, `name`, `kind`, `description` (optional), `custodian`, `payload` (text); or multipart with `file` instead of `payload` (`name` may default to filename) |
| `POST /verify` | `id` → freshly computed SHA-256, baseline, status, UTC timestamp, forensic note |
| `POST /transfer` | `id`, `custodian`, `reason` |
| `GET /audit` | Chronological events and hash-link validation |
| `GET /report` | Downloadable JSON report, including its own export audit event |
| `GET /users`, `POST /users` | Admin-only list or upsert using `username`, `password`, `role`; may not update own account |

## Integrity and deployment boundaries

- OpenSSL computes SHA-256 over stored bytes, including embedded NULs. A match indicates bit-level consistency with the registration baseline. It does **not** establish original source provenance, authorship, or authenticity.
- Business changes and their audit events commit together. The API exposes no historical audit mutation route; SQLite triggers reject ordinary updates/deletes. Each event hashes the previous digest and a canonical JSON array of the event fields. Sequence IDs order events that share one timestamp.
- The ledger is tamper-evident **relative to a trusted checkpoint**. A privileged party controlling the database can replace the database, truncate the ledger, or recompute a chain. An operational deployment would need externally anchored checkpoints, storage hardening and retention controls, encrypted backups, identity management, TLS, and rate limiting. Do not use demo passwords or store real evidence in this training instance.
- Passwords use salted PBKDF2-HMAC-SHA256. Sessions use random bearer tokens, stored as digests server-side, and expire after eight hours.

## Test and source layout

Run `./smoke-test.sh` (requires `curl`, `jq`, `sha256sum`, and Bash). It starts an isolated test database and checks authentication, RBAC, SHA-256 against a binary upload, both verification states, transfers, hash-chain validity, report export, and session revocation on role change.

- `main.cpp` — C++ HTTP routes, storage, authentication, evidence integrity, and ledger.
- `public/` — Responsive Quantum Forest Slate interface and client code.
- `httplib.h`, `json.hpp` — Vendored cpp-httplib v0.18.7 and nlohmann/json v3.11.3, with their MIT licenses included.
