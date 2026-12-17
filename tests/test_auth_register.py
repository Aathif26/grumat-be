import uuid
from collections.abc import AsyncGenerator
from unittest.mock import AsyncMock

import pytest
from app.core.config import settings
from app.core.security import decode_access_token, hash_refresh_token
from app.db.session import get_session_factory
from app.main import app
from app.modules.auth.models import AuthSession
from app.modules.auth.repository import AuthSessionRepository
from app.modules.users.models import User, UserProfile
from httpx import ASGITransport, AsyncClient
from sqlalchemy import delete, select


@pytest.fixture
async def cleanup_test_users() -> AsyncGenerator[list[str], None]:
    """Track test email addresses and remove their records after each test."""
    emails: list[str] = []
    yield emails
    if not emails or not settings.DATABASE_URL:
        return
    session_factory = get_session_factory()
    async with session_factory() as session:
        await session.execute(delete(User).where(User.email.in_(emails)))
        await session.commit()


async def test_register_success(cleanup_test_users: list[str]) -> None:
    """Verify successful registration creates user, profile, session, and returns token pair."""
    if not settings.DATABASE_URL:
        pytest.skip("DATABASE_URL is not configured.")

    email = f"Test-Reg-{uuid.uuid4().hex[:8]}@Example.com"
    normalized_email = email.lower()
    cleanup_test_users.append(normalized_email)

    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url="http://testserver",
    ) as client:
        response = await client.post(
            "/api/v1/auth/register",
            json={
                "full_name": "  Ada Lovelace  ",
                "email": email,
                "password": "StrongPassword1",
                "confirm_password": "StrongPassword1",
            },
        )

    assert response.status_code == 201
    body = response.json()
    assert body["token_type"] == "bearer"
    assert body["expires_in"] == settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60
    assert body["access_token"]
    assert body["refresh_token"]

    user_data = body["user"]
    assert user_data["email"] == normalized_email
    assert user_data["full_name"] == "Ada Lovelace"
    assert user_data["is_active"] is True
    assert user_data["is_email_verified"] is False
    assert "password_hash" not in user_data
    assert "password" not in user_data

    claims = decode_access_token(body["access_token"])
    assert claims["sub"] == user_data["id"]

    session_factory = get_session_factory()
    async with session_factory() as db:
        user = (
            await db.execute(select(User).where(User.email == normalized_email))
        ).scalar_one()
        assert user.password_hash.startswith("$argon2id$")

        profile = (
            await db.execute(select(UserProfile).where(UserProfile.user_id == user.id))
        ).scalar_one()
        assert profile.full_name == "Ada Lovelace"

        auth_session = (
            await db.execute(select(AuthSession).where(AuthSession.user_id == user.id))
        ).scalar_one()
        assert auth_session.token_hash == hash_refresh_token(body["refresh_token"])


async def test_register_duplicate_and_case_insensitive_email(
    cleanup_test_users: list[str],
) -> None:
    """Verify duplicate and case-insensitive duplicate emails return 409 Conflict."""
    if not settings.DATABASE_URL:
        pytest.skip("DATABASE_URL is not configured.")

    email = f"dup-{uuid.uuid4().hex[:8]}@example.com"
    cleanup_test_users.append(email)

    payload = {
        "full_name": "Grace Hopper",
        "email": email,
        "password": "StrongPassword1",
        "confirm_password": "StrongPassword1",
    }

    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url="http://testserver",
    ) as client:
        first = await client.post("/api/v1/auth/register", json=payload)
        assert first.status_code == 201

        exact_dup = await client.post("/api/v1/auth/register", json=payload)
        assert exact_dup.status_code == 409
        assert exact_dup.json()["error"] == "email_already_exists"

        case_dup_payload = {**payload, "email": email.upper()}
        case_dup = await client.post("/api/v1/auth/register", json=case_dup_payload)
        assert case_dup.status_code == 409
        assert case_dup.json()["error"] == "email_already_exists"


async def test_register_rejects_invalid_email() -> None:
    """Verify invalid email format is rejected with 422."""
    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url="http://testserver",
    ) as client:
        response = await client.post(
            "/api/v1/auth/register",
            json={
                "full_name": "Test User",
                "email": "not-an-email",
                "password": "StrongPassword1",
                "confirm_password": "StrongPassword1",
            },
        )

    assert response.status_code == 422
    assert response.json()["error"] == "validation_error"


@pytest.mark.parametrize(
    "weak_password",
    [
        "short1A",
        "alllowercase1",
        "ALLUPPERCASE1",
        "NoDigitsHere",
    ],
)
async def test_register_rejects_weak_password(weak_password: str) -> None:
    """Verify weak passwords failing complexity rules return 422."""
    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url="http://testserver",
    ) as client:
        response = await client.post(
            "/api/v1/auth/register",
            json={
                "full_name": "Test User",
                "email": "weak@example.com",
                "password": weak_password,
                "confirm_password": weak_password,
            },
        )

    assert response.status_code == 422
    assert response.json()["error"] == "validation_error"


async def test_register_rejects_password_mismatch() -> None:
    """Verify mismatched password and confirm_password returns 422."""
    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url="http://testserver",
    ) as client:
        response = await client.post(
            "/api/v1/auth/register",
            json={
                "full_name": "Test User",
                "email": "mismatch@example.com",
                "password": "StrongPassword1",
                "confirm_password": "DifferentPassword1",
            },
        )

    assert response.status_code == 422
    assert response.json()["error"] == "validation_error"


async def test_register_rejects_extra_user_id_field() -> None:
    """Verify user_id cannot be supplied in the registration request."""
    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url="http://testserver",
    ) as client:
        response = await client.post(
            "/api/v1/auth/register",
            json={
                "user_id": str(uuid.uuid4()),
                "full_name": "Test User",
                "email": "extra@example.com",
                "password": "StrongPassword1",
                "confirm_password": "StrongPassword1",
            },
        )

    assert response.status_code == 422
    assert response.json()["error"] == "validation_error"


async def test_register_rolls_back_transaction_on_failure(
    monkeypatch: pytest.MonkeyPatch,
    cleanup_test_users: list[str],
) -> None:
    """Verify database transaction rolls back user and profile if session creation fails."""
    if not settings.DATABASE_URL:
        pytest.skip("DATABASE_URL is not configured.")

    email = f"rollback-{uuid.uuid4().hex[:8]}@example.com"
    cleanup_test_users.append(email)

    monkeypatch.setattr(
        AuthSessionRepository,
        "create_session",
        AsyncMock(side_effect=RuntimeError("Simulated session persistence failure")),
    )

    async with AsyncClient(
        transport=ASGITransport(app=app, raise_app_exceptions=False),
        base_url="http://testserver",
    ) as client:
        response = await client.post(
            "/api/v1/auth/register",
            json={
                "full_name": "Rollback User",
                "email": email,
                "password": "StrongPassword1",
                "confirm_password": "StrongPassword1",
            },
        )

    assert response.status_code == 500

    session_factory = get_session_factory()
    async with session_factory() as db:
        user = (
            await db.execute(select(User).where(User.email == email))
        ).scalar_one_or_none()
        assert user is None
