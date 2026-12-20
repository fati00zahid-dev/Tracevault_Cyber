#!/usr/bin/env bash
# TraceVault v2 — Cyber Security Edition launcher
# Ensures .env exists (secrets auto-generated), then serves on 127.0.0.1:8081
set -euo pipefail
cd "$(dirname "$0")"

[ -f .env ] || cp .env.example .env

# Resolve host/port/db from the environment (.env) so UI, API and config agree.
read -r HOST PORT < <(python3 -c "from app.config import cfg; print(cfg.host, cfg.port)")
export TRACEVAULT_DEMO="${TRACEVAULT_DEMO:-1}"

echo "TRACEVAULT v2 → http://127.0.0.1:${PORT}  (host=${HOST}, demo seed=${TRACEVAULT_DEMO})"
exec python3 -m uvicorn app.main:app --host "${HOST}" --port "${PORT}" --log-level info
