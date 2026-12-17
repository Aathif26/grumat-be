import uuid
from collections.abc import AsyncGenerator
from datetime import timedelta

import pytest
from app.core.config import settings
from app.core.security import create_access_token
from app.db.session import get_session_factory
from app.main import app
from app.modules.users.models import User, UserProfile
from httpx import ASGITransport, AsyncClient
from sqlalchemy import delete, select, update


@pytest.fixture
async def cleanup_profile_users() -> AsyncGenerator[list[str], None]:
    """Track test email addresses and remove their records after each test."""
    emails: list[str] = []
    yield emails
    if not emails or not settings.DATABASE_URL:
        return
    session_factory = get_session_factory()
    async with session_factory() as session:
        await session.execute(delete(User).where(User.email.in_(emails)))
        await session.commit()


async def _register_user(
    client: AsyncClient,
    email: str,
    full_name: str = "Profile User",
    password: str = "StrongPassword1",
) -> tuple[str, str]:
    """Register a user and return (user_id, access_token)."""
    response = await client.post(
        "/api/v1/auth/register",
        json={
            "full_name": full_name,
            "email": email,
            "password": password,
            "confirm_password": password,
        },
    )
    assert response.status_code == 201
    body = response.json()
    return body["user"]["id"], body["access_token"]


async def test_get_me_returns_authenticated_user(
    cleanup_profile_users: list[str],
) -> None:
    """Verify GET /api/v1/users/me returns the authenticated user's profile."""
    if not settings.DATABASE_URL:
        pytest.skip("DATABASE_URL is not configured.")

    email = f"me-get-{uuid.uuid4().hex[:8]}@example.com"
    cleanup_profile_users.append(email)

    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url="http://testserver",
    ) as client:
        user_id, access_token = await _register_user(client, email, full_name="Ada Lovelace")

        response = await client.get(
            "/api/v1/users/me",
            headers={"Authorization": f"Bearer {access_token}"},
        )

    assert response.status_code == 200
    body = response.json()
    assert body["id"] == user_id
    assert body["email"] == email
    assert body["full_name"] == "Ada Lovelace"
    assert body["is_active"] is True
    assert body["is_email_verified"] is False
    assert body["created_at"]
    assert "password_hash" not in body


async def test_patch_me_updates_full_name_and_updated_at(
    cleanup_profile_users: list[str],
) -> None:
    """Verify PATCH /api/v1/users/me updates full_name and profile updated_at."""
    if not settings.DATABASE_URL:
        pytest.skip("DATABASE_URL is not configured.")

    email = f"me-patch-{uuid.uuid4().hex[:8]}@example.com"
    cleanup_profile_users.append(email)

    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url="http://testserver",
    ) as client:
        user_id, access_token = await _register_user(client, email, full_name="Old Name")

        session_factory = get_session_factory()
        async with session_factory() as db:
            before_profile = (
                await db.execute(
                    select(UserProfile).where(UserProfile.user_id == uuid.UUID(user_id))
                )
            ).scalar_one()
            before_updated_at = before_profile.updated_at

        response = await client.patch(
            "/api/v1/users/me",
            headers={"Authorization": f"Bearer {access_token}"},
            json={"full_name": "  Updated Name  "},
        )

    assert response.status_code == 200
    body = response.json()
    assert body["id"] == user_id
    assert body["full_name"] == "Updated Name"

    async with session_factory() as db:
        after_profile = (
            await db.execute(
                select(UserProfile).where(UserProfile.user_id == uuid.UUID(user_id))
            )
        ).scalar_one()
        assert after_profile.full_name == "Updated Name"
        assert after_profile.updated_at >= before_updated_at


@pytest.mark.parametrize(
    "disallowed_payload",
    [
        {"full_name": "New Name", "password": "NewPassword1"},
        {"full_name": "New Name", "is_active": False},
        {"full_name": "New Name", "is_email_verified": True},
        {"full_name": "New Name", "user_id": str(uuid.uuid4())},
        {"full_name": "New Name", "email": "other@example.com"},
        {"full_name": "   "},
    ],
)
async def test_patch_me_rejects_disallowed_or_blank_fields(
    disallowed_payload: dict[str, object],
    cleanup_profile_users: list[str],
) -> None:
    """Verify PATCH /api/v1/users/me rejects password, status, or user_id fields."""
    if not settings.DATABASE_URL:
        pytest.skip("DATABASE_URL is not configured.")

    email = f"me-forbid-{uuid.uuid4().hex[:8]}@example.com"
    cleanup_profile_users.append(email)

    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url="http://testserver",
    ) as client:
        _, access_token = await _register_user(client, email)
        response = await client.patch(
            "/api/v1/users/me",
            headers={"Authorization": f"Bearer {access_token}"},
            json=disallowed_payload,
        )

    assert response.status_code == 422
    assert response.json()["error"] == "validation_error"


async def test_users_me_rejects_unauthenticated_expired_and_invalid_tokens() -> None:
    """Verify GET and PATCH /api/v1/users/me reject missing, expired, and invalid JWTs."""
    expired_token = create_access_token(
        uuid.uuid4(),
        expires_delta=timedelta(seconds=-10),
    )

    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url="http://testserver",
    ) as client:
        unauth_get = await client.get("/api/v1/users/me")
        unauth_patch = await client.patch("/api/v1/users/me", json={"full_name": "Test"})
        expired_get = await client.get(
            "/api/v1/users/me",
            headers={"Authorization": f"Bearer {expired_token}"},
        )
        invalid_get = await client.get(
            "/api/v1/users/me",
            headers={"Authorization": "Bearer not.a.valid.jwt"},
        )

    for res in (unauth_get, unauth_patch, expired_get, invalid_get):
        assert res.status_code == 401
        assert res.json()["error"] == "invalid_token"


async def test_users_me_rejects_inactive_account(
    cleanup_profile_users: list[str],
) -> None:
    """Verify inactive accounts are rejected even with a valid access token."""
    if not settings.DATABASE_URL:
        pytest.skip("DATABASE_URL is not configured.")

    email = f"me-inact-{uuid.uuid4().hex[:8]}@example.com"
    cleanup_profile_users.append(email)

    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url="http://testserver",
    ) as client:
        _, access_token = await _register_user(client, email)

        session_factory = get_session_factory()
        async with session_factory() as db:
            await db.execute(update(User).where(User.email == email).values(is_active=False))
            await db.commit()

        response = await client.get(
            "/api/v1/users/me",
            headers={"Authorization": f"Bearer {access_token}"},
        )

    assert response.status_code == 403
    assert response.json()["error"] == "inactive_account"


async def test_users_me_isolates_profiles_between_users(
    cleanup_profile_users: list[str],
) -> None:
    """Verify one user cannot view or modify another user's profile."""
    if not settings.DATABASE_URL:
        pytest.skip("DATABASE_URL is not configured.")

    email_a = f"me-iso-a-{uuid.uuid4().hex[:8]}@example.com"
    email_b = f"me-iso-b-{uuid.uuid4().hex[:8]}@example.com"
    cleanup_profile_users.extend([email_a, email_b])

    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url="http://testserver",
    ) as client:
        user_a_id, token_a = await _register_user(client, email_a, full_name="User A")
        user_b_id, token_b = await _register_user(client, email_b, full_name="User B")

        patch_a = await client.patch(
            "/api/v1/users/me",
            headers={"Authorization": f"Bearer {token_a}"},
            json={"full_name": "User A Updated"},
        )
        assert patch_a.status_code == 200
        assert patch_a.json()["id"] == user_a_id

        get_b = await client.get(
            "/api/v1/users/me",
            headers={"Authorization": f"Bearer {token_b}"},
        )
        assert get_b.status_code == 200
        assert get_b.json()["id"] == user_b_id
        assert get_b.json()["full_name"] == "User B"
