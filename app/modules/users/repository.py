from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.modules.users.models import User, UserProfile


class UserRepository:
    """Data-access layer for user and user profile records."""

    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    async def get_by_email(self, email: str) -> User | None:
        """Fetch a user by normalized email address (case-insensitive)."""
        normalized = email.strip().lower()
        stmt = (
            select(User)
            .options(selectinload(User.profile))
            .where(func.lower(User.email) == normalized)
        )
        result = await self.session.execute(stmt)
        return result.scalar_one_or_none()

    async def get_by_id(self, user_id: UUID) -> User | None:
        """Fetch a user by primary key UUID."""
        stmt = (
            select(User)
            .options(selectinload(User.profile))
            .where(User.id == user_id)
        )
        result = await self.session.execute(stmt)
        return result.scalar_one_or_none()

    async def create_user_with_profile(
        self,
        *,
        email: str,
        password_hash: str,
        full_name: str,
    ) -> User:
        """Create a User and its associated UserProfile within the active transaction."""
        user = User(
            email=email.strip().lower(),
            password_hash=password_hash,
        )
        self.session.add(user)
        await self.session.flush()

        profile = UserProfile(
            user_id=user.id,
            full_name=full_name.strip(),
        )
        self.session.add(profile)
        await self.session.flush()
        user.profile = profile
        return user

    async def update_profile_full_name(self, *, user: User, full_name: str) -> User:
        """Update or create the user's profile full_name within the active transaction."""
        cleaned = full_name.strip()
        if user.profile is None:
            profile = UserProfile(user_id=user.id, full_name=cleaned)
            self.session.add(profile)
            await self.session.flush()
            user.profile = profile
        else:
            user.profile.full_name = cleaned
            await self.session.flush()
            await self.session.refresh(user.profile)
        return user
