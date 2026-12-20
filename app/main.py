"""TraceVault v2 — Cyber Security Edition.

FastAPI application: JSON API under /api, dependency-free dark forensic
frontend served from public/. Secrets and settings come from the environment
(see .env.example).
"""
from __future__ import annotations

import logging
import traceback

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles

from app import db as db_mod
from app.config import PUBLIC_DIR, cfg
from app.routers import (alerts, audit_trail, auth, cases, comparator,
                         evidence, ioc_check, overview, report,
                         security_admin, threats, users)

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("tracevault")

API_PREFIX = "/api"

app = FastAPI(
    title="TraceVault",
    description="Digital evidence chain-of-custody laboratory — Cyber Security Edition",
    version="2.0.0",
    docs_url="/api/docs",
    openapi_url="/api/openapi.json",
)


# --------------------------------------------------------------------------
# Middleware: never cache API responses; basic hardening headers.
# --------------------------------------------------------------------------
@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    if request.url.path.startswith(API_PREFIX):
        response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "same-origin"
    return response


# --------------------------------------------------------------------------
# Error handling — uniform {"error": "..."} payloads for the frontend.
# --------------------------------------------------------------------------
@app.exception_handler(HTTPException)
async def http_exc_handler(request: Request, exc: HTTPException):
    return JSONResponse(status_code=exc.status_code, content={"error": exc.detail})


@app.exception_handler(RequestValidationError)
async def validation_exc_handler(request: Request, exc: RequestValidationError):
    first = exc.errors()[0] if exc.errors() else {}
    loc = ".".join(str(p) for p in first.get("loc", []) if p != "body")
    msg = first.get("msg", "invalid input")
    return JSONResponse(status_code=400,
                        content={"error": f"Malformed request ({loc}): {msg}"})


@app.exception_handler(Exception)
async def unhandled_exc_handler(request: Request, exc: Exception):
    log.error("Unhandled error on %s %s\n%s", request.method, request.url.path,
              traceback.format_exc())
    return JSONResponse(status_code=500,
                        content={"error": "Internal laboratory service error"})


# --------------------------------------------------------------------------
# API routes
# --------------------------------------------------------------------------
for router in (auth.router, users.router, overview.router, cases.router,
               evidence.router, comparator.router, audit_trail.router,
               report.router, ioc_check.router, alerts.router,
               security_admin.router, threats.router):
    app.include_router(router, prefix=API_PREFIX)


@app.get("/api/health")
def health():
    return {"ok": True, "service": "tracevault", "version": "2.0.0"}


@app.api_route("/api/{rest:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE"])
def api_not_found(rest: str):
    raise HTTPException(404, "Endpoint not found")


# --------------------------------------------------------------------------
# Frontend (mounted last so /api routes win)
# --------------------------------------------------------------------------
db_mod.init_db()
if PUBLIC_DIR.is_dir():
    app.mount("/", StaticFiles(directory=str(PUBLIC_DIR), html=True), name="static")


def main() -> None:
    import uvicorn
    print(f"TRACEVAULT v2 listening on http://{cfg.host}:{cfg.port} "
          f"(db={cfg.db_path}, demo_seed={cfg.demo_seed})")
    uvicorn.run("app.main:app", host=cfg.host, port=cfg.port, log_level="info")


if __name__ == "__main__":
    main()
