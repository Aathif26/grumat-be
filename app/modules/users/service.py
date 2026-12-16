from app.modules.users.repository import UserRepository


class UserService:
    """Business logic layer for user operations."""

    def __init__(self, repository: UserRepository) -> None:
        self.repository = repository
