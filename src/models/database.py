"""
Database Engine & Session Factory — Async PostgreSQL connection management.

Security checks:
- Connection pooling prevents resource exhaustion attacks
- Async sessions ensure non-blocking I/O under load
- Pool size limits defend against connection flooding
"""

from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine, AsyncSession, async_sessionmaker
from sqlalchemy.orm import DeclarativeBase
from config.security_config import settings


# Create async engine with connection pooling
engine = create_async_engine(
    settings.database_url,
    pool_size=settings.db_pool_size,
    max_overflow=settings.db_max_overflow,
    echo=False,  # Never echo SQL in production — prevents info leakage
    pool_pre_ping=True,  # Validates connections before use
)

# Session factory — each request gets its own session
async_session_factory = async_sessionmaker(
    engine,
    class_=AsyncSession,
    expire_on_commit=False,
)


class Base(DeclarativeBase):
    """Base class for all ORM models."""
    pass


async def get_db() -> AsyncSession:
    """
    Dependency injection for FastAPI routes.
    Yields a database session and ensures cleanup on completion.

    Security: Each request gets an isolated session — prevents
    cross-request data leakage.
    """
    async with async_session_factory() as session:
        try:
            yield session
        finally:
            await session.close()


# Number of the PostgreSQL advisory lock for creating tables
SETUP_LOCK = 0x53455455  # "SETU"


async def init_db():
    """
    Initialize database tables on startup.
    In production, use Alembic migrations instead.
    """
    async with engine.begin() as conn:
        # Workers that start together take turns
        await conn.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": SETUP_LOCK})
        await conn.run_sync(Base.metadata.create_all)
        await protect_audit_log(conn)


async def protect_audit_log(conn) -> None:
    """
    Make PostgreSQL refuse UPDATE, DELETE and TRUNCATE on the audit log.
    Security: Stops mistakes and injected SQL. A superuser or the owner of the
    table can switch it off, which is why checkpoints are kept elsewhere.
    """
    exists = await conn.scalar(text(
        "SELECT 1 FROM pg_trigger WHERE tgname = 'audit_logs_append_only' "
        "AND tgrelid = 'audit_logs'::regclass"
    ))
    if exists:
        return
    await conn.execute(text("""
        CREATE OR REPLACE FUNCTION refuse_audit_change() RETURNS trigger AS $$
        BEGIN
            RAISE EXCEPTION 'audit_logs is append-only: % refused', TG_OP;
        END
        $$ LANGUAGE plpgsql
    """))
    await conn.execute(text(
        "CREATE TRIGGER audit_logs_append_only "
        "BEFORE UPDATE OR DELETE OR TRUNCATE ON audit_logs "
        "FOR EACH STATEMENT EXECUTE FUNCTION refuse_audit_change()"
    ))
