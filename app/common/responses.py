from pydantic import BaseModel


class HealthResponse(BaseModel):
    """Application and database health check response schema."""

    status: str
    app: str
    environment: str
    database: str


class DatabaseHealthResponse(BaseModel):
    """Database connectivity health check response schema."""

    status: str
    database: str


class ErrorDetail(BaseModel):
    """Field-level validation or error detail."""

    field: str | None = None
    message: str


class ErrorResponse(BaseModel):
    """Consistent API error response schema."""

    error: str
    message: str
    details: list[ErrorDetail] | None = None


class MessageResponse(BaseModel):
    """Generic message response schema."""

    message: str
