import logging

from fastapi import FastAPI, Response
from fastapi.middleware.cors import CORSMiddleware

from app.api.router import api_router
from app.api.v1.endpoints.health import evaluate_health
from app.common.responses import HealthResponse
from app.core.config import settings
from app.core.exceptions import register_exception_handlers
from app.core.logging import setup_logging

logger = logging.getLogger(__name__)


def create_app() -> FastAPI:
    """Create and configure the FastAPI application instance."""
    setup_logging(settings.LOG_LEVEL)

    application = FastAPI(
        title=settings.APP_NAME,
        description="Personal Study Management Platform",
        version="0.1.0",
        debug=settings.DEBUG,
        docs_url=None if settings.is_production else "/docs",
        redoc_url=None if settings.is_production else "/redoc",
        openapi_url=None if settings.is_production else "/openapi.json",
    )

    application.add_middleware(
        CORSMiddleware,
        allow_origins=settings.CORS_ORIGINS,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "Accept"],
    )

    register_exception_handlers(application)

    @application.get("/health", response_model=HealthResponse, tags=["health"])
    async def root_health_check(response: Response) -> HealthResponse:
        """Root health endpoint reporting application and database status."""
        return await evaluate_health(response)

    application.include_router(api_router)
    logger.info("Initialized %s in %s mode", settings.APP_NAME, settings.APP_ENV)
    return application


app = create_app()
