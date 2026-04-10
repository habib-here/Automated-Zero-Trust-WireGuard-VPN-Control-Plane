"""
Database Engine & Session Factory — Async PostgreSQL connection management.

Security checks:
- Connection pooling prevents resource exhaustion attacks
- Async sessions ensure non-blocking I/O under load
- Pool size limits defend against connection flooding
"""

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


async def init_db():
    """
    Initialize database tables on startup.
    In production, use Alembic migrations instead.
    """
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
