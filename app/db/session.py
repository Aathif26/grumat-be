from collections.abc import AsyncGenerator

from sqlalchemy import text
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from app.core.config import settings


def create_db_engine(database_url: str | None = None) -> AsyncEngine:
    """Create a SQLAlchemy 2.x async engine with development-appropriate pooling."""
    url = database_url or settings.DATABASE_URL
    if not url:
        raise RuntimeError(
            "DATABASE_URL is not configured. Set it in your .env file or environment."
        )

    return create_async_engine(
        url,
        echo=settings.DEBUG,
        pool_size=5,
        max_overflow=10,
        pool_timeout=30,
        pool_recycle=1800,
        pool_pre_ping=True,
    )


engine: AsyncEngine | None = create_db_engine() if settings.DATABASE_URL else None

AsyncSessionLocal: async_sessionmaker[AsyncSession] | None = (
    async_sessionmaker(
        bind=engine,
        class_=AsyncSession,
        expire_on_commit=False,
        autoflush=False,
    )
    if engine is not None
    else None
)


def get_session_factory() -> async_sessionmaker[AsyncSession]:
    """Return the initialized async session factory, creating it if needed."""
    global engine, AsyncSessionLocal
    if AsyncSessionLocal is None:
        engine = create_db_engine()
        AsyncSessionLocal = async_sessionmaker(
            bind=engine,
            class_=AsyncSession,
            expire_on_commit=False,
            autoflush=False,
        )
    return AsyncSessionLocal


async def get_db() -> AsyncGenerator[AsyncSession, None]:
    """Yield an async database session and guarantee cleanup after the request."""
    session_factory = get_session_factory()
    async with session_factory() as session:
        try:
            yield session
        except Exception:
            await session.rollback()
            raise
        finally:
            await session.close()


async def check_db_connection() -> bool:
    """Verify PostgreSQL connectivity by executing a lightweight SELECT 1 query."""
    session_factory = get_session_factory()
    async with session_factory() as session:
        result = await session.execute(text("SELECT 1"))
        return result.scalar_one() == 1
