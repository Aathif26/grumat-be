from sqlalchemy.ext.asyncio import AsyncSession


class UserRepository:
    """Data-access layer for user records."""

    def __init__(self, session: AsyncSession) -> None:
        self.session = session
