from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from .config import settings
from .database import close_pool, get_connection, init_pool, put_connection
from .migration_runner import SchemaMigrationError, verify_schema
from .routers import (
    ai_detection,
    alert_management,
    analytics,
    audit,
    auth,
    dashboard,
    roles,
    teams,
    users,
    network,
    intrusion,
)
from .services.capture_service import capture_manager
from .services.live_flow_evaluator import live_flow_evaluator

app = FastAPI(
    title="NetShield AI API",
    description="AI-Powered Network Anomaly Detection and Predictive Intrusion Monitoring Platform - Module 1: User Management",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[o.strip() for o in settings.CORS_ORIGINS.split(",") if o.strip()],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

API_PREFIX = "/api/v1"
app.include_router(auth.router, prefix=API_PREFIX)
app.include_router(users.router, prefix=API_PREFIX)
app.include_router(roles.router, prefix=API_PREFIX)
app.include_router(teams.router, prefix=API_PREFIX)
app.include_router(audit.router, prefix=API_PREFIX)
app.include_router(network.router, prefix=API_PREFIX)
app.include_router(intrusion.router, prefix=API_PREFIX)
app.include_router(alert_management.router, prefix=API_PREFIX)
app.include_router(analytics.router, prefix=API_PREFIX)
app.include_router(ai_detection.router, prefix=API_PREFIX)
app.include_router(dashboard.router, prefix=API_PREFIX)


@app.on_event("startup")
def startup():
    # Verify (never apply) migrations before starting DB-dependent
    # services. A failed check aborts startup, so the live-flow evaluator
    # below is never started against an inconsistent schema.
    global _schema_verified
    init_pool()
    conn = get_connection()
    try:
        verify_schema(conn)
    except SchemaMigrationError as exc:
        raise RuntimeError(
            f"Database schema verification failed: {exc} "
            "Fix with 'python scripts/migrate.py apply --expect-database "
            "<database-name>' (fresh database) "
            "or 'python scripts/migrate.py baseline <version> "
            "--expect-database <database-name>' (existing "
            "database), then restart."
        ) from exc
    finally:
        try:
            conn.rollback()
        except Exception:
            pass
        put_connection(conn)
    _schema_verified = True
    live_flow_evaluator.start()


@app.on_event("shutdown")
def shutdown():
    capture_manager.shutdown()
    live_flow_evaluator.shutdown()
    close_pool()


_schema_verified = False


@app.get("/health")
def health():
    if _schema_verified:
        return JSONResponse(
            status_code=200,
            content={
                "status": "ok",
                "service": "netshield-ai-api",
                "schema_migrations": "verified",
            },
        )
    return JSONResponse(
        status_code=503,
        content={
            "status": "unhealthy",
            "service": "netshield-ai-api",
            "schema_migrations": "not_verified",
        },
    )
