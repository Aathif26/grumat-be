import logging

from fastapi import APIRouter, Response, status

from app.common.responses import DatabaseHealthResponse, HealthResponse
from app.core.config import settings
from app.db.session import check_db_connection

logger = logging.getLogger(__name__)

router = APIRouter(tags=["health"])


async def _is_database_connected() -> bool:
    """Safely check database connectivity without propagating internal errors."""
    if not settings.DATABASE_URL:
        return False
    try:
        return await check_db_connection()
    except Exception:
        logger.warning("Database health check failed", exc_info=True)
        return False


async def evaluate_health(response: Response) -> HealthResponse:
    """Evaluate application and database health status."""
    db_ok = await _is_database_connected()
    if not db_ok:
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
        return HealthResponse(
            status="degraded",
            app=settings.APP_NAME,
            environment=settings.APP_ENV,
            database="disconnected",
        )

    return HealthResponse(
        status="ok",
        app=settings.APP_NAME,
        environment=settings.APP_ENV,
        database="connected",
    )


@router.get(
    "/health",
    response_model=HealthResponse,
    responses={status.HTTP_503_SERVICE_UNAVAILABLE: {"model": HealthResponse}},
)
async def health_check(response: Response) -> HealthResponse:
    """Return application and database connectivity status."""
    return await evaluate_health(response)


@router.get(
    "/health/db",
    response_model=DatabaseHealthResponse,
    responses={status.HTTP_503_SERVICE_UNAVAILABLE: {"model": DatabaseHealthResponse}},
)
async def database_health_check(response: Response) -> DatabaseHealthResponse:
    """Verify PostgreSQL connectivity."""
    db_ok = await _is_database_connected()
    if not db_ok:
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
        return DatabaseHealthResponse(status="degraded", database="disconnected")

    return DatabaseHealthResponse(status="ok", database="connected")
