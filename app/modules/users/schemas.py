from uuid import UUID

from pydantic import BaseModel, EmailStr


class UserRead(BaseModel):
    """Public user representation schema."""

    id: UUID
    email: EmailStr
    full_name: str | None = None
