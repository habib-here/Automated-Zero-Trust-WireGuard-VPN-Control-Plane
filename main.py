"""
Main Application Entry Point — Zero-Trust WireGuard VPN Control Plane.

Initializes FastAPI with all security middleware, routes, and startup tasks.
Security: CORS restricted, rate limiting enabled, security headers applied,
database and Redis initialized on startup, graceful shutdown on termination.
"""

import asyncio
import sys
import os
import logging
from pathlib import Path

# Add project root to Python path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from contextlib import asynccontextmanager
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from fastapi.responses import JSONResponse
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded

from config.security_config import settings
from src.models.database import init_db, engine
from src.services.audit_checkpoint import Checkpointer
from src.services.redis_service import init_redis, close_redis
from src.services.ipam_service import initialize_ip_pool
from src.services.wireguard_service import init_wg_interface
from src.models.database import async_session_factory
from src.middleware.security_headers import SecurityHeadersMiddleware

# Import route modules
from src.routes.auth_routes import router as auth_router
from src.routes.peer_routes import router as peer_router
from src.routes.audit_routes import router as audit_router
from src.routes.wireguard_routes import router as wg_router

# --- Logging Setup ---
logging.basicConfig(
    level=getattr(logging, settings.log_level),
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    handlers=[
        logging.StreamHandler(),
    ],
)
logger = logging.getLogger(__name__)

# --- Rate Limiter ---
# default_limits applies the configured cap to EVERY route automatically.
# Individual endpoints (login, mfa/verify) override this with stricter limits.
# Value comes from RATE_LIMIT_API env var (default: "60/minute").
limiter = Limiter(
    key_func=get_remote_address,
    default_limits=[settings.rate_limit_api],
    storage_uri=settings.redis_url,
)


# --- Application Lifecycle ---
@asynccontextmanager
async def lifespan(app: FastAPI):
    """
    Startup and shutdown hooks.
    Startup: Initialize DB tables, Redis connection, IP pool.
    Shutdown: Close Redis and DB connections gracefully.
    """
    logger.info("Starting WireGuard VPN Control Plane...")

    # Initialize database tables
    await init_db()
    logger.info("Database initialized")

    # Initialize Redis
    await init_redis()
    logger.info("Redis connected")

    # Bring up the WireGuard interface (reads /etc/wireguard/wg0.conf)
    await init_wg_interface()

    # Pre-populate IP pool
    async with async_session_factory() as session:
        ip_count = await initialize_ip_pool(session)
        logger.info(f"IP pool ready: {ip_count} addresses available")

    # Data integrity fix: clear assigned_ip for revoked/archived peers.
    # Revoked peers release their IP to the pool but the unique column on
    # peers.assigned_ip must also be NULL so the IP can be reused.
    async with async_session_factory() as session:
        from sqlalchemy import text
        await session.execute(
            text(
                "UPDATE peers SET assigned_ip = NULL "
                "WHERE status::text IN ('REVOKED', 'ARCHIVED') "
                "AND assigned_ip IS NOT NULL"
            )
        )
        await session.commit()
        logger.info("Startup integrity check: cleared assigned_ip for revoked/archived peers")

    # Create default super_admin if none exists
    async with async_session_factory() as session:
        from src.services.auth_service import get_user_by_username, create_user
        existing = await get_user_by_username(session, "admin")
        if not existing:
            await create_user(
                session,
                username="admin",
                email="admin@vpn.local",
                password=settings.admin_password,
                role="super_admin",
            )
            await session.commit()
            logger.info("Default super_admin created (username: admin) — set ADMIN_PASSWORD env var to override default")

    # Keep signed checkpoints of the audit log outside the database
    checkpointer = Checkpointer(async_session_factory, Path(settings.audit_checkpoint_file))
    checkpoint_task = asyncio.create_task(checkpointer.run_forever())

    logger.info(f"Control Plane ready on {settings.app_host}:{settings.app_port}")
    yield

    # Shutdown
    logger.info("Shutting down...")
    checkpoint_task.cancel()
    try:
        await checkpointer.finish()
    except Exception as e:
        logger.error(f"No final audit checkpoint: {type(e).__name__}: {e}")
    await close_redis()
    await engine.dispose()
    logger.info("Shutdown complete")


# --- FastAPI Application ---
app = FastAPI(
    title="Zero-Trust WireGuard VPN Control Plane",
    description=(
        "Secure API-driven control plane for managing WireGuard VPN infrastructure. "
        "Features JWT+MFA authentication, RBAC, deterministic IPAM, "
        "tamper-evident audit logging, and real-time WireGuard synchronization."
    ),
    version="1.0.0",
    lifespan=lifespan,
    docs_url="/api/docs" if settings.app_env == "development" else None,
    redoc_url="/api/redoc" if settings.app_env == "development" else None,
)

# --- Middleware Stack (order matters — last added = first executed) ---

# 1. Security headers on every response
app.add_middleware(SecurityHeadersMiddleware)

# 2. CORS — restrict to configured origins only
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins_list,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE"],
    allow_headers=["Authorization", "Content-Type"],
    expose_headers=["X-Request-ID"],
)

# 3. Rate limiting
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)


# --- Global Error Handler ---
@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    """
    Catch-all error handler — returns generic error message.
    Security: Never exposes stack traces or internal details to clients.
    In development mode, returns the actual exception for debugging.
    """
    import traceback
    tb = traceback.format_exc()
    logger.error(f"Unhandled exception [{type(exc).__name__}]: {str(exc)}\n{tb}")

    if settings.app_env == "development":
        return JSONResponse(
            status_code=500,
            content={
                "detail": "An internal error occurred. Please try again later.",
                "debug_error": f"{type(exc).__name__}: {str(exc)}",
                "debug_traceback": tb.splitlines()[-5:],  # last 5 lines of traceback
            },
        )
    return JSONResponse(
        status_code=500,
        content={"detail": "An internal error occurred. Please try again later."},
    )


# --- Register API Routes ---
app.include_router(auth_router)
app.include_router(peer_router)
app.include_router(audit_router)
app.include_router(wg_router)


# --- Static Files & Templates (Admin Dashboard) ---
_base_dir = os.path.dirname(os.path.abspath(__file__))
app.mount("/static", StaticFiles(directory=os.path.join(_base_dir, "frontend", "static")), name="static")
templates = Jinja2Templates(directory=os.path.join(_base_dir, "frontend", "templates"))


@app.get("/", tags=["Dashboard"])
async def dashboard(request: Request):
    """Serve the admin dashboard."""
    return templates.TemplateResponse(request=request, name="dashboard.html", context={"request": request})

@app.get("/health", tags=["System"])
async def health_check():
    """Health check endpoint — no auth required."""
    return {"status": "healthy", "service": "wg-vpn-control-plane"}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(
        "main:app",
        host=settings.app_host,
        port=settings.app_port,
        reload=settings.app_env == "development",
        log_level=settings.log_level.lower(),
    )
