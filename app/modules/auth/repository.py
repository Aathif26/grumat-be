from datetime import datetime
from uuid import UUID

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.modules.auth.models import AuthSession, PasswordResetToken


class AuthSessionRepository:
    """Data-access layer for refresh token auth sessions."""

    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    async def create_session(
        self,
        *,
        user_id: UUID,
        token_hash: str,
        token_family_id: UUID,
        expires_at: datetime,
    ) -> AuthSession:
        """Persist a new hashed refresh token session within the active transaction."""
        auth_session = AuthSession(
            user_id=user_id,
            token_hash=token_hash,
            token_family_id=token_family_id,
            expires_at=expires_at,
        )
        self.session.add(auth_session)
        await self.session.flush()
        return auth_session

    async def get_by_token_hash_for_update(self, token_hash: str) -> AuthSession | None:
        """Fetch an auth session by token_hash with a row-level FOR UPDATE lock."""
        stmt = (
            select(AuthSession)
            .where(AuthSession.token_hash == token_hash)
            .with_for_update()
        )
        result = await self.session.execute(stmt)
        return result.scalar_one_or_none()

    async def revoke_family(self, *, token_family_id: UUID, revoked_at: datetime) -> None:
        """Revoke all active sessions belonging to a token family."""
        stmt = (
            update(AuthSession)
            .where(
                AuthSession.token_family_id == token_family_id,
                AuthSession.revoked_at.is_(None),
            )
            .values(revoked_at=revoked_at)
        )
        await self.session.execute(stmt)

    async def revoke_all_for_user(self, *, user_id: UUID, revoked_at: datetime) -> None:
        """Revoke all active sessions belonging to a specific user."""
        stmt = (
            update(AuthSession)
            .where(
                AuthSession.user_id == user_id,
                AuthSession.revoked_at.is_(None),
            )
            .values(revoked_at=revoked_at)
        )
        await self.session.execute(stmt)


class PasswordResetTokenRepository:
    """Data-access layer for single-use password reset tokens."""

    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    async def invalidate_active_for_user(self, *, user_id: UUID, used_at: datetime) -> None:
        """Mark any prior unused reset tokens for the user as invalidated."""
        stmt = (
            update(PasswordResetToken)
            .where(
                PasswordResetToken.user_id == user_id,
                PasswordResetToken.used_at.is_(None),
            )
            .values(used_at=used_at)
        )
        await self.session.execute(stmt)

    async def create_token(
        self,
        *,
        user_id: UUID,
        token_hash: str,
        expires_at: datetime,
    ) -> PasswordResetToken:
        """Persist a new hashed password reset token within the active transaction."""
        reset_token = PasswordResetToken(
            user_id=user_id,
            token_hash=token_hash,
            expires_at=expires_at,
        )
        self.session.add(reset_token)
        await self.session.flush()
        return reset_token

    async def get_by_token_hash_for_update(self, token_hash: str) -> PasswordResetToken | None:
        """Fetch a password reset token by token_hash with a FOR UPDATE lock."""
        stmt = (
            select(PasswordResetToken)
            .where(PasswordResetToken.token_hash == token_hash)
            .with_for_update()
        )
        result = await self.session.execute(stmt)
        return result.scalar_one_or_none()
