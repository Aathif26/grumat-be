import pytest
from app.core.config import settings
from app.db.session import check_db_connection, get_db
from app.main import app
from httpx import ASGITransport, AsyncClient
from sqlalchemy import text


async def test_postgres_connectivity() -> None:
    """Verify SQLAlchemy async engine and session can execute SELECT 1 on PostgreSQL."""
    if not settings.DATABASE_URL:
        pytest.skip("DATABASE_URL is not configured.")

    assert await check_db_connection() is True


async def test_get_db_session_lifecycle() -> None:
    """Verify get_db yields a working AsyncSession and executes a query."""
    if not settings.DATABASE_URL:
        pytest.skip("DATABASE_URL is not configured.")

    async for session in get_db():
        result = await session.execute(text("SELECT 1"))
        assert result.scalar_one() == 1


async def test_health_db_endpoint() -> None:
    """Verify GET /api/v1/health/db succeeds against PostgreSQL."""
    if not settings.DATABASE_URL:
        pytest.skip("DATABASE_URL is not configured.")

    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url="http://testserver",
    ) as client:
        response = await client.get("/api/v1/health/db")

    assert response.status_code == 200
    assert response.json() == {
        "status": "ok",
        "database": "connected",
    }
