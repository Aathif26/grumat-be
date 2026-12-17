import uuid
from collections.abc import AsyncGenerator

import pytest
from app.core.config import settings
from app.core.security import decode_access_token, hash_refresh_token
from app.db.session import get_session_factory
from app.main import app
from app.modules.auth.models import AuthSession
from app.modules.users.models import User
from httpx import ASGITransport, AsyncClient
from sqlalchemy import delete, select, update


@pytest.fixture
async def cleanup_login_users() -> AsyncGenerator[list[str], None]:
    """Track test email addresses and remove their records after each test."""
    emails: list[str] = []
    yield emails
    if not emails or not settings.DATABASE_URL:
        return
    session_factory = get_session_factory()
    async with session_factory() as session:
        await session.execute(delete(User).where(User.email.in_(emails)))
        await session.commit()


async def _register_user(client: AsyncClient, email: str, password: str = "StrongPassword1") -> str:
    """Helper to register a user and return their user ID."""
    response = await client.post(
        "/api/v1/auth/register",
        json={
            "full_name": "Login Test User",
            "email": email,
            "password": password,
            "confirm_password": password,
        },
    )
    assert response.status_code == 201
    return response.json()["user"]["id"]


async def test_login_success_sets_cookie_and_creates_session(
    cleanup_login_users: list[str],
) -> None:
    """Verify login returns access token + user, sets HttpOnly cookie, and creates session."""
    if not settings.DATABASE_URL:
        pytest.skip("DATABASE_URL is not configured.")

    email = f"login-{uuid.uuid4().hex[:8]}@example.com"
    cleanup_login_users.append(email)

    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url="http://testserver",
    ) as client:
        user_id = await _register_user(client, email)

        response = await client.post(
            "/api/v1/auth/login",
            json={
                "email": f"  {email.upper()}  ",
                "password": "StrongPassword1",
            },
        )

    assert response.status_code == 200
    body = response.json()
    assert body["token_type"] == "bearer"
    assert body["expires_in"] == settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60
    assert body["access_token"]
    assert "refresh_token" not in body
    assert body["user"]["id"] == user_id
    assert body["user"]["email"] == email
    assert "password_hash" not in body["user"]

    claims = decode_access_token(body["access_token"])
    assert claims["sub"] == user_id

    set_cookie_header = response.headers.get("set-cookie", "")
    assert f"{settings.REFRESH_COOKIE_NAME}=" in set_cookie_header
    assert "HttpOnly" in set_cookie_header
    assert "Path=/api/v1/auth" in set_cookie_header
    assert "SameSite=lax" in set_cookie_header
    assert f"Max-Age={settings.REFRESH_TOKEN_EXPIRE_DAYS * 86400}" in set_cookie_header

    cookie_value = response.cookies.get(settings.REFRESH_COOKIE_NAME)
    assert cookie_value

    session_factory = get_session_factory()
    async with session_factory() as db:
        auth_session = (
            await db.execute(
                select(AuthSession).where(
                    AuthSession.token_hash == hash_refresh_token(cookie_value)
                )
            )
        ).scalar_one_or_none()
        assert auth_session is not None
        assert str(auth_session.user_id) == user_id


async def test_login_cookie_is_secure_in_production(
    monkeypatch: pytest.MonkeyPatch,
    cleanup_login_users: list[str],
) -> None:
    """Verify the refresh cookie includes the Secure flag when running in production."""
    if not settings.DATABASE_URL:
        pytest.skip("DATABASE_URL is not configured.")

    email = f"prod-cookie-{uuid.uuid4().hex[:8]}@example.com"
    cleanup_login_users.append(email)

    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url="http://testserver",
    ) as client:
        await _register_user(client, email)

        monkeypatch.setattr(settings, "APP_ENV", "production")
        response = await client.post(
            "/api/v1/auth/login",
            json={"email": email, "password": "StrongPassword1"},
        )

    assert response.status_code == 200
    set_cookie_header = response.headers.get("set-cookie", "")
    assert "HttpOnly" in set_cookie_header
    assert "Secure" in set_cookie_header


async def test_login_incorrect_password_and_unknown_email(
    cleanup_login_users: list[str],
) -> None:
    """Verify wrong password and unknown email both return generic 401 invalid_credentials."""
    if not settings.DATABASE_URL:
        pytest.skip("DATABASE_URL is not configured.")

    email = f"wrong-pw-{uuid.uuid4().hex[:8]}@example.com"
    cleanup_login_users.append(email)

    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url="http://testserver",
    ) as client:
        await _register_user(client, email)

        wrong_pw_res = await client.post(
            "/api/v1/auth/login",
            json={"email": email, "password": "WrongPassword1"},
        )
        unknown_res = await client.post(
            "/api/v1/auth/login",
            json={"email": f"unknown-{uuid.uuid4().hex[:8]}@example.com", "password": "Any"},
        )

    assert wrong_pw_res.status_code == 401
    assert unknown_res.status_code == 401
    assert wrong_pw_res.json() == unknown_res.json() == {
        "error": "invalid_credentials",
        "message": "Invalid email or password.",
    }


async def test_login_inactive_account_rejected(
    cleanup_login_users: list[str],
) -> None:
    """Verify inactive accounts cannot log in."""
    if not settings.DATABASE_URL:
        pytest.skip("DATABASE_URL is not configured.")

    email = f"inactive-{uuid.uuid4().hex[:8]}@example.com"
    cleanup_login_users.append(email)

    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url="http://testserver",
    ) as client:
        await _register_user(client, email)

        session_factory = get_session_factory()
        async with session_factory() as db:
            await db.execute(update(User).where(User.email == email).values(is_active=False))
            await db.commit()

        response = await client.post(
            "/api/v1/auth/login",
            json={"email": email, "password": "StrongPassword1"},
        )

    assert response.status_code == 403
    assert response.json() == {
        "error": "inactive_account",
        "message": "Account is inactive.",
    }


async def test_login_supports_multiple_sessions_for_one_user(
    cleanup_login_users: list[str],
) -> None:
    """Verify logging in from multiple devices creates distinct sessions for the user."""
    if not settings.DATABASE_URL:
        pytest.skip("DATABASE_URL is not configured.")

    email = f"multi-{uuid.uuid4().hex[:8]}@example.com"
    cleanup_login_users.append(email)

    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url="http://testserver",
    ) as client:
        user_id = await _register_user(client, email)
        login_one = await client.post(
            "/api/v1/auth/login",
            json={"email": email, "password": "StrongPassword1"},
        )
        login_two = await client.post(
            "/api/v1/auth/login",
            json={"email": email, "password": "StrongPassword1"},
        )

    assert login_one.status_code == 200
    assert login_two.status_code == 200
    cookie_one = login_one.cookies.get(settings.REFRESH_COOKIE_NAME)
    cookie_two = login_two.cookies.get(settings.REFRESH_COOKIE_NAME)
    assert cookie_one and cookie_two
    assert cookie_one != cookie_two

    session_factory = get_session_factory()
    async with session_factory() as db:
        sessions = (
            await db.execute(
                select(AuthSession).where(AuthSession.user_id == uuid.UUID(user_id))
            )
        ).scalars().all()
        # 1 from registration + 2 from logins = 3 distinct sessions
        assert len(sessions) == 3
        assert len({s.token_hash for s in sessions}) == 3
        assert len({s.token_family_id for s in sessions}) == 3


async def test_login_rejects_extra_user_id_field() -> None:
    """Verify user_id cannot be supplied in the login request."""
    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url="http://testserver",
    ) as client:
        response = await client.post(
            "/api/v1/auth/login",
            json={
                "user_id": str(uuid.uuid4()),
                "email": "extra@example.com",
                "password": "StrongPassword1",
            },
        )

    assert response.status_code == 422
    assert response.json()["error"] == "validation_error"
