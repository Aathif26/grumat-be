from sqlalchemy.ext.asyncio import AsyncSession

from app.modules.users.models import User
from app.modules.users.repository import UserRepository
from app.modules.users.schemas import UserProfileUpdate, UserRead


class UserService:
    """Business logic layer for user profile operations."""

    def __init__(self, session: AsyncSession, repository: UserRepository) -> None:
        self.session = session
        self.repository = repository

    def get_current_profile(self, user: User) -> UserRead:
        """Map the authenticated user and profile to a safe UserRead schema."""
        return UserRead(
            id=user.id,
            email=user.email,
            full_name=user.profile.full_name if user.profile else None,
            is_active=user.is_active,
            is_email_verified=user.is_email_verified,
            created_at=user.created_at,
        )

    async def update_current_profile(
        self,
        user: User,
        payload: UserProfileUpdate,
    ) -> UserRead:
        """Update the authenticated user's profile inside a database transaction."""
        try:
            updated_user = await self.repository.update_profile_full_name(
                user=user,
                full_name=payload.full_name,
            )
            await self.session.commit()
        except Exception:
            await self.session.rollback()
            raise

        return self.get_current_profile(updated_user)
