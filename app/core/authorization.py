from typing import Protocol
from uuid import UUID

from fastapi import status

from app.core.exceptions import AppException


class OwnedRecord(Protocol):
    """Protocol for domain models that belong to an individual grumat user."""

    user_id: UUID


def assert_owner[OwnedT: OwnedRecord](
    record: OwnedT | None,
    authenticated_user_id: UUID,
    *,
    resource_name: str = "Resource",
) -> OwnedT:
    """Enforce single-user ownership without leaking cross-user resource existence.

    Prefer filtering by `(Model.id == resource_id, Model.user_id == current_user.id)`
    directly in repository queries. Use this helper as a defense-in-depth guard
    in domain services; it raises 404 for both missing and unowned records so
    one user cannot probe another user's resource IDs.
    """
    if record is None or record.user_id != authenticated_user_id:
        raise AppException(
            message=f"{resource_name} not found.",
            status_code=status.HTTP_404_NOT_FOUND,
            error="not_found",
        )
    return record
