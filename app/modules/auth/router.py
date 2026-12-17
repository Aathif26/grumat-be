from datetime import datetime

from fastapi import APIRouter, Depends, Request, Response, status
from fastapi.responses import JSONResponse
from sqlalchemy.ext.asyncio import AsyncSession

from app.common.email import EmailService, get_email_service
from app.common.responses import ErrorResponse, MessageResponse
from app.core.config import settings
from app.db.session import get_db
from app.modules.auth.dependencies import (
    get_current_user,
    rate_limit_login,
    rate_limit_password_recovery,
    verify_cookie_origin,
)
from app.modules.auth.repository import AuthSessionRepository, PasswordResetTokenRepository
from app.modules.auth.schemas import (
    ForgotPasswordRequest,
    LoginRequest,
    LoginResponse,
    RefreshResponse,
    RegisterRequest,
    RegisterResponse,
    ResetPasswordRequest,
)
from app.modules.auth.service import AuthService, InvalidRefreshTokenError
from app.modules.users.models import User
from app.modules.users.repository import UserRepository

router = APIRouter(prefix="/auth", tags=["auth"])


def _set_refresh_cookie(response: Response, refresh_token: str, expires_at: datetime) -> None:
    """Attach the HttpOnly refresh token cookie with consistent security attributes."""
    response.set_cookie(
        key=settings.REFRESH_COOKIE_NAME,
        value=refresh_token,
        httponly=True,
        secure=settings.is_production,
        samesite=settings.REFRESH_COOKIE_SAMESITE,
        path=f"{settings.API_V1_PREFIX}/auth",
        max_age=settings.REFRESH_TOKEN_EXPIRE_DAYS * 86400,
        expires=expires_at,
    )


def _clear_refresh_cookie(response: Response) -> None:
    """Clear the HttpOnly refresh token cookie on invalid or revoked refresh attempts."""
    response.delete_cookie(
        key=settings.REFRESH_COOKIE_NAME,
        path=f"{settings.API_V1_PREFIX}/auth",
        httponly=True,
        secure=settings.is_production,
        samesite=settings.REFRESH_COOKIE_SAMESITE,
    )


def get_auth_service(
    db: AsyncSession = Depends(get_db),
    email_service: EmailService = Depends(get_email_service),
) -> AuthService:
    """Construct an AuthService with request-scoped repositories."""
    return AuthService(
        session=db,
        user_repository=UserRepository(db),
        session_repository=AuthSessionRepository(db),
        reset_token_repository=PasswordResetTokenRepository(db),
        email_service=email_service,
    )


@router.post(
    "/register",
    response_model=RegisterResponse,
    status_code=status.HTTP_201_CREATED,
)
async def register(
    payload: RegisterRequest,
    auth_service: AuthService = Depends(get_auth_service),
) -> RegisterResponse:
    """Register a new grumat user account and return an immediate token pair."""
    return await auth_service.register(payload)


@router.post(
    "/login",
    response_model=LoginResponse,
    status_code=status.HTTP_200_OK,
    dependencies=[Depends(rate_limit_login)],
)
async def login(
    payload: LoginRequest,
    response: Response,
    auth_service: AuthService = Depends(get_auth_service),
) -> LoginResponse:
    """Authenticate a user, set an HttpOnly refresh cookie, and return an access token."""
    result = await auth_service.login(payload)
    _set_refresh_cookie(response, result.refresh_token, result.refresh_expires_at)
    return result.response


@router.post(
    "/refresh",
    response_model=RefreshResponse,
    status_code=status.HTTP_200_OK,
    dependencies=[Depends(verify_cookie_origin)],
)
async def refresh(
    request: Request,
    response: Response,
    auth_service: AuthService = Depends(get_auth_service),
) -> RefreshResponse | JSONResponse:
    """Rotate the refresh token cookie and issue a new access token."""
    raw_refresh_token = request.cookies.get(settings.REFRESH_COOKIE_NAME)
    try:
        result = await auth_service.refresh(raw_refresh_token)
    except InvalidRefreshTokenError as exc:
        error_payload = ErrorResponse(error=exc.error, message=exc.message)
        error_response = JSONResponse(
            status_code=exc.status_code,
            content=error_payload.model_dump(exclude_none=True),
        )
        _clear_refresh_cookie(error_response)
        return error_response

    _set_refresh_cookie(response, result.refresh_token, result.refresh_expires_at)
    return result.response


@router.post(
    "/logout",
    response_model=MessageResponse,
    status_code=status.HTTP_200_OK,
    dependencies=[Depends(verify_cookie_origin)],
)
async def logout(
    request: Request,
    response: Response,
    auth_service: AuthService = Depends(get_auth_service),
) -> MessageResponse:
    """Revoke the current refresh session and clear the refresh token cookie."""
    raw_refresh_token = request.cookies.get(settings.REFRESH_COOKIE_NAME)
    await auth_service.logout(raw_refresh_token)
    _clear_refresh_cookie(response)
    return MessageResponse(message="Logged out successfully.")


@router.post(
    "/logout-all",
    response_model=MessageResponse,
    status_code=status.HTTP_200_OK,
    dependencies=[Depends(verify_cookie_origin)],
)
async def logout_all(
    response: Response,
    current_user: User = Depends(get_current_user),
    auth_service: AuthService = Depends(get_auth_service),
) -> MessageResponse:
    """Revoke all active refresh sessions for the authenticated user and clear cookie."""
    await auth_service.logout_all(current_user.id)
    _clear_refresh_cookie(response)
    return MessageResponse(message="Logged out from all sessions.")


@router.post(
    "/forgot-password",
    response_model=MessageResponse,
    status_code=status.HTTP_200_OK,
    dependencies=[Depends(rate_limit_password_recovery)],
)
async def forgot_password(
    payload: ForgotPasswordRequest,
    auth_service: AuthService = Depends(get_auth_service),
) -> MessageResponse:
    """Initiate password reset without disclosing whether the email exists."""
    await auth_service.forgot_password(payload)
    return MessageResponse(
        message="If an account with that email exists, a password reset link has been sent."
    )


@router.post(
    "/reset-password",
    response_model=MessageResponse,
    status_code=status.HTTP_200_OK,
    dependencies=[Depends(rate_limit_password_recovery)],
)
async def reset_password(
    payload: ResetPasswordRequest,
    auth_service: AuthService = Depends(get_auth_service),
) -> MessageResponse:
    """Reset the user's password using a valid single-use reset token."""
    await auth_service.reset_password(payload)
    return MessageResponse(message="Password has been reset successfully.")
