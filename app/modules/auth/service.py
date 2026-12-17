import uuid
from dataclasses import dataclass
from datetime import UTC, datetime

from fastapi import status
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.common.email import EmailService, get_email_service
from app.core.config import settings
from app.core.exceptions import AppException
from app.core.security import (
    create_access_token,
    generate_password_reset_token,
    generate_refresh_token,
    get_password_reset_expiry,
    get_refresh_token_expiry,
    hash_password,
    hash_password_reset_token,
    hash_refresh_token,
    verify_password,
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
from app.modules.users.repository import UserRepository
from app.modules.users.schemas import UserRead


class InvalidRefreshTokenError(AppException):
    """Raised when a refresh cookie is missing, invalid, expired, or revoked."""

    def __init__(
        self,
        message: str = "Invalid refresh token.",
        status_code: int = status.HTTP_401_UNAUTHORIZED,
        error: str = "invalid_refresh_token",
    ) -> None:
        super().__init__(message=message, status_code=status_code, error=error)


@dataclass(frozen=True, slots=True)
class LoginResult:
    """Internal result carrying the public login response and refresh cookie metadata."""

    response: LoginResponse
    refresh_token: str
    refresh_expires_at: datetime


@dataclass(frozen=True, slots=True)
class RefreshResult:
    """Internal result carrying the public refresh response and rotated cookie metadata."""

    response: RefreshResponse
    refresh_token: str
    refresh_expires_at: datetime


class AuthService:
    """Business logic layer for authentication operations."""

    def __init__(
        self,
        session: AsyncSession,
        user_repository: UserRepository,
        session_repository: AuthSessionRepository,
        reset_token_repository: PasswordResetTokenRepository | None = None,
        email_service: EmailService | None = None,
    ) -> None:
        self.session = session
        self.user_repository = user_repository
        self.session_repository = session_repository
        self.reset_token_repository = reset_token_repository or PasswordResetTokenRepository(
            session
        )
        self.email_service = email_service or get_email_service()

    async def register(self, payload: RegisterRequest) -> RegisterResponse:
        """Register a new user, create their profile, and issue an initial token pair."""
        normalized_email = str(payload.email).strip().lower()

        existing_user = await self.user_repository.get_by_email(normalized_email)
        if existing_user is not None:
            raise AppException(
                message="An account with this email already exists.",
                status_code=status.HTTP_409_CONFLICT,
                error="email_already_exists",
            )

        password_hash = hash_password(payload.password)
        refresh_token = generate_refresh_token()
        refresh_token_hash = hash_refresh_token(refresh_token)
        token_family_id = uuid.uuid4()
        expires_at = get_refresh_token_expiry()

        try:
            user = await self.user_repository.create_user_with_profile(
                email=normalized_email,
                password_hash=password_hash,
                full_name=payload.full_name,
            )
            await self.session_repository.create_session(
                user_id=user.id,
                token_hash=refresh_token_hash,
                token_family_id=token_family_id,
                expires_at=expires_at,
            )
            await self.session.commit()
        except IntegrityError as exc:
            await self.session.rollback()
            raise AppException(
                message="An account with this email already exists.",
                status_code=status.HTTP_409_CONFLICT,
                error="email_already_exists",
            ) from exc
        except Exception:
            await self.session.rollback()
            raise

        access_token = create_access_token(user.id)
        user_read = UserRead(
            id=user.id,
            email=user.email,
            full_name=user.profile.full_name if user.profile else None,
            is_active=user.is_active,
            is_email_verified=user.is_email_verified,
            created_at=user.created_at,
        )

        return RegisterResponse(
            access_token=access_token,
            refresh_token=refresh_token,
            token_type="bearer",
            expires_in=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
            user=user_read,
        )

    async def login(self, payload: LoginRequest) -> LoginResult:
        """Authenticate a user, persist a refresh session, and issue an access token."""
        normalized_email = str(payload.email).strip().lower()
        user = await self.user_repository.get_by_email(normalized_email)

        if user is None or not verify_password(payload.password, user.password_hash):
            raise AppException(
                message="Invalid email or password.",
                status_code=status.HTTP_401_UNAUTHORIZED,
                error="invalid_credentials",
            )

        if not user.is_active:
            raise AppException(
                message="Account is inactive.",
                status_code=status.HTTP_403_FORBIDDEN,
                error="inactive_account",
            )

        refresh_token = generate_refresh_token()
        refresh_token_hash = hash_refresh_token(refresh_token)
        token_family_id = uuid.uuid4()
        expires_at = get_refresh_token_expiry()

        try:
            await self.session_repository.create_session(
                user_id=user.id,
                token_hash=refresh_token_hash,
                token_family_id=token_family_id,
                expires_at=expires_at,
            )
            await self.session.commit()
        except Exception:
            await self.session.rollback()
            raise

        access_token = create_access_token(user.id)
        user_read = UserRead(
            id=user.id,
            email=user.email,
            full_name=user.profile.full_name if user.profile else None,
            is_active=user.is_active,
            is_email_verified=user.is_email_verified,
            created_at=user.created_at,
        )

        return LoginResult(
            response=LoginResponse(
                access_token=access_token,
                token_type="bearer",
                expires_in=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
                user=user_read,
            ),
            refresh_token=refresh_token,
            refresh_expires_at=expires_at,
        )

    async def refresh(self, raw_refresh_token: str | None) -> RefreshResult:
        """Validate and rotate a refresh token session, preventing reuse and races."""
        if not raw_refresh_token:
            raise InvalidRefreshTokenError("Refresh token is missing.")

        token_hash = hash_refresh_token(raw_refresh_token)
        now = datetime.now(UTC)

        try:
            auth_session = await self.session_repository.get_by_token_hash_for_update(token_hash)
            if auth_session is None:
                raise InvalidRefreshTokenError("Invalid refresh token.")

            if auth_session.revoked_at is not None:
                await self.session_repository.revoke_family(
                    token_family_id=auth_session.token_family_id,
                    revoked_at=now,
                )
                await self.session.commit()
                raise InvalidRefreshTokenError(
                    message="Refresh token has been revoked.",
                    error="refresh_token_reused",
                )

            if auth_session.expires_at <= now:
                auth_session.revoked_at = now
                await self.session.commit()
                raise InvalidRefreshTokenError(
                    message="Refresh token has expired.",
                    error="refresh_token_expired",
                )

            user = await self.user_repository.get_by_id(auth_session.user_id)
            if user is None or not user.is_active:
                await self.session_repository.revoke_family(
                    token_family_id=auth_session.token_family_id,
                    revoked_at=now,
                )
                await self.session.commit()
                raise InvalidRefreshTokenError(
                    message="Account is inactive.",
                    status_code=status.HTTP_403_FORBIDDEN,
                    error="inactive_account",
                )

            new_refresh_token = generate_refresh_token()
            new_token_hash = hash_refresh_token(new_refresh_token)
            new_expires_at = get_refresh_token_expiry()

            new_session = await self.session_repository.create_session(
                user_id=user.id,
                token_hash=new_token_hash,
                token_family_id=auth_session.token_family_id,
                expires_at=new_expires_at,
            )
            auth_session.revoked_at = now
            auth_session.last_used_at = now
            auth_session.replaced_by_session_id = new_session.id
            await self.session.commit()
        except InvalidRefreshTokenError:
            raise
        except Exception:
            await self.session.rollback()
            raise

        access_token = create_access_token(user.id)
        return RefreshResult(
            response=RefreshResponse(
                access_token=access_token,
                token_type="bearer",
                expires_in=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
            ),
            refresh_token=new_refresh_token,
            refresh_expires_at=new_expires_at,
        )

    async def logout(self, raw_refresh_token: str | None) -> None:
        """Revoke the session associated with the presented refresh token if present."""
        if not raw_refresh_token:
            return

        token_hash = hash_refresh_token(raw_refresh_token)
        now = datetime.now(UTC)

        try:
            auth_session = await self.session_repository.get_by_token_hash_for_update(token_hash)
            if auth_session is not None and auth_session.revoked_at is None:
                auth_session.revoked_at = now
                auth_session.last_used_at = now
                await self.session.commit()
        except Exception:
            await self.session.rollback()
            raise

    async def logout_all(self, user_id: uuid.UUID) -> None:
        """Revoke all active refresh sessions belonging to the authenticated user."""
        now = datetime.now(UTC)
        try:
            await self.session_repository.revoke_all_for_user(
                user_id=user_id,
                revoked_at=now,
            )
            await self.session.commit()
        except Exception:
            await self.session.rollback()
            raise

    async def forgot_password(self, payload: ForgotPasswordRequest) -> None:
        """Initiate password recovery without revealing whether the account exists."""
        normalized_email = str(payload.email).strip().lower()
        user = await self.user_repository.get_by_email(normalized_email)
        if user is None or not user.is_active:
            return

        raw_token = generate_password_reset_token()
        token_hash = hash_password_reset_token(raw_token)
        expires_at = get_password_reset_expiry()
        now = datetime.now(UTC)

        try:
            await self.reset_token_repository.invalidate_active_for_user(
                user_id=user.id,
                used_at=now,
            )
            await self.reset_token_repository.create_token(
                user_id=user.id,
                token_hash=token_hash,
                expires_at=expires_at,
            )
            await self.session.commit()
        except Exception:
            await self.session.rollback()
            raise

        reset_link = f"{settings.FRONTEND_URL.rstrip('/')}/reset-password?token={raw_token}"
        await self.email_service.send_password_reset_email(
            to_email=user.email,
            reset_link=reset_link,
        )

    async def reset_password(self, payload: ResetPasswordRequest) -> None:
        """Verify reset token, update password, mark token used, and revoke all sessions."""
        token_hash = hash_password_reset_token(payload.token)
        now = datetime.now(UTC)

        try:
            reset_token = await self.reset_token_repository.get_by_token_hash_for_update(
                token_hash
            )
            if (
                reset_token is None
                or reset_token.used_at is not None
                or reset_token.expires_at <= now
            ):
                raise AppException(
                    message="Invalid or expired password reset token.",
                    status_code=status.HTTP_400_BAD_REQUEST,
                    error="invalid_reset_token",
                )

            user = await self.user_repository.get_by_id(reset_token.user_id)
            if user is None or not user.is_active:
                raise AppException(
                    message="Invalid or expired password reset token.",
                    status_code=status.HTTP_400_BAD_REQUEST,
                    error="invalid_reset_token",
                )

            user.password_hash = hash_password(payload.new_password)
            reset_token.used_at = now
            await self.session_repository.revoke_all_for_user(
                user_id=user.id,
                revoked_at=now,
            )
            await self.session.commit()
        except AppException:
            raise
        except Exception:
            await self.session.rollback()
            raise
