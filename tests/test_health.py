import pytest
from app.core.config import settings
from app.main import app
from httpx import ASGITransport, AsyncClient


@pytest.mark.parametrize("path", ["/health", "/api/v1/health"])
async def test_health_endpoints(path: str) -> None:
    """Verify root and v1 health endpoints return app and database status."""
    if not settings.DATABASE_URL:
        pytest.skip("DATABASE_URL is not configured.")

    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url="http://testserver",
    ) as client:
        response = await client.get(path)

    assert response.status_code == 200
    assert response.json() == {
        "status": "ok",
        "app": "grumat",
        "environment": settings.APP_ENV,
        "database": "connected",
    }
