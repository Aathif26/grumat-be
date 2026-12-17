import uuid
from typing import Annotated
from urllib.parse import urlparse

from fastapi import Depends, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.exceptions import AppException
from app.core.security import InvalidTokenError, decode_access_token
from app.db.session import get_db
from app.modules.users.models import User
from app.modules.users.repository import UserRepository

_bearer_scheme = HTTPBearer(auto_error=False)


async def rate_limit_login(_request: Request) -> None:
    """Rate-limiting integration point for login attempts.

    Placeholder hook where Redis/SlowAPI or sliding-window IP/email throttling
    can be enforced before credential verification.
    """
    return None


async def rate_limit_password_recovery(_request: Request) -> None:
    """Rate-limiting integration point for forgot-password and reset-password attempts."""
    return None


async def verify_cookie_origin(request: Request) -> None:
    """Validate Origin/Referer on cookie-authenticated state-changing endpoints."""
    if "*" in settings.CORS_ORIGINS:
        return

    origin = request.headers.get("origin")
    if origin is None:
        referer = request.headers.get("referer")
        if referer:
            parsed = urlparse(referer)
            if parsed.scheme and parsed.netloc:
                origin = f"{parsed.scheme}://{parsed.netloc}"

    if origin is not None and origin not in settings.CORS_ORIGINS:
        raise AppException(
            message="Origin not allowed.",
            status_code=status.HTTP_403_FORBIDDEN,
            error="invalid_origin",
        )


async def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer_scheme),
    db: AsyncSession = Depends(get_db),
) -> User:
    """Authenticate the Bearer JWT and return the active User."""
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise InvalidTokenError("Authentication credentials were not provided.")

    payload = decode_access_token(credentials.credentials)
    try:
        user_id = uuid.UUID(str(payload["sub"]))
    except ValueError as exc:
        raise InvalidTokenError("Invalid token subject.") from exc

    user = await UserRepository(db).get_by_id(user_id)
    if user is None:
        raise InvalidTokenError("User account not found.")

    if not user.is_active:
        raise AppException(
            message="Account is inactive.",
            status_code=status.HTTP_403_FORBIDDEN,
            error="inactive_account",
        )

    return user


CurrentUser = Annotated[User, Depends(get_current_user)]
