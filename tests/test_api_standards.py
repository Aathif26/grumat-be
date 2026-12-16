import pytest
from app.core.config import Settings
from app.core.exceptions import AppException, register_exception_handlers
from app.main import app
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from pydantic import BaseModel, ValidationError


class _SamplePayload(BaseModel):
    count: int


async def test_http_404_error_response() -> None:
    """Verify HTTP 404 responses use the standardized ErrorResponse format."""
    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url="http://testserver",
    ) as client:
        response = await client.get("/api/v1/does-not-exist")

    assert response.status_code == 404
    assert response.json() == {
        "error": "http_error",
        "message": "Not Found",
    }


async def test_validation_and_app_exception_responses() -> None:
    """Verify RequestValidationError and AppException produce consistent JSON errors."""
    test_app = FastAPI()
    register_exception_handlers(test_app)

    @test_app.post("/items")
    async def create_item(payload: _SamplePayload) -> dict[str, int]:
        return {"count": payload.count}

    @test_app.get("/domain-error")
    async def raise_domain_error() -> None:
        raise AppException(message="Study goal not found.", status_code=404, error="not_found")

    async with AsyncClient(
        transport=ASGITransport(app=test_app),
        base_url="http://testserver",
    ) as client:
        validation_res = await client.post("/items", json={"count": "not-an-int"})
        domain_res = await client.get("/domain-error")

    assert validation_res.status_code == 422
    validation_body = validation_res.json()
    assert validation_body["error"] == "validation_error"
    assert validation_body["message"] == "Request validation failed."
    assert validation_body["details"][0]["field"] == "count"

    assert domain_res.status_code == 404
    assert domain_res.json() == {
        "error": "not_found",
        "message": "Study goal not found.",
    }


async def test_cors_allows_configured_origin() -> None:
    """Verify CORS headers are returned for an allowed Next.js origin."""
    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url="http://testserver",
    ) as client:
        response = await client.options(
            "/api/v1/health",
            headers={
                "Origin": "http://localhost:3000",
                "Access-Control-Request-Method": "GET",
            },
        )

    assert response.status_code == 200
    assert response.headers.get("access-control-allow-origin") == "http://localhost:3000"


def test_production_rejects_wildcard_cors() -> None:
    """Verify production settings reject wildcard CORS origins."""
    with pytest.raises(ValidationError):
        Settings(
            APP_ENV="production",
            DEBUG=False,
            CORS_ORIGINS="*",
        )


async def test_unhandled_exception_hides_internal_details() -> None:
    """Verify unhandled exceptions return 500 without leaking stack traces."""
    test_app = FastAPI()
    register_exception_handlers(test_app)

    @test_app.get("/boom")
    async def boom() -> None:
        raise RuntimeError("sensitive internal database detail")

    async with AsyncClient(
        transport=ASGITransport(app=test_app, raise_app_exceptions=False),
        base_url="http://testserver",
    ) as client:
        response = await client.get("/boom")

    assert response.status_code == 500
    assert response.json() == {
        "error": "internal_server_error",
        "message": "An unexpected error occurred.",
    }


async def test_swagger_docs_and_openapi_schema() -> None:
    """Verify Swagger UI and OpenAPI schema are served in development."""
    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url="http://testserver",
    ) as client:
        docs_res = await client.get("/docs")
        openapi_res = await client.get("/openapi.json")

    assert docs_res.status_code == 200
    assert "Swagger UI" in docs_res.text
    assert openapi_res.status_code == 200
    assert openapi_res.json()["info"]["title"] == "grumat"
