"""Shared FastAPI dependencies for protected domain modules."""

from typing import Annotated

from fastapi import Depends
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.session import get_db
from app.modules.auth.dependencies import CurrentUser, get_current_user

DbSession = Annotated[AsyncSession, Depends(get_db)]

__all__ = ["CurrentUser", "DbSession", "get_current_user", "get_db"]
