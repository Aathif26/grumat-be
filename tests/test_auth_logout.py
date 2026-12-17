import uuid
from collections.abc import AsyncGenerator
from datetime import UTC, datetime, timedelta

import pytest
from app.core.config import settings
from app.core.security import hash_refresh_token
from app.db.session import get_session_factory
from app.main import app
from app.modules.auth.models import AuthSession
from app.modules.users.models import User
from httpx import ASGITransport, AsyncClient
from sqlalchemy import delete, select, update


@pytest.fixture
async def cleanup_logout_users() -> AsyncGenerator[list[str], None]:
    """Track test email addresses and remove their records after each test."""
    emails: list[str] = []
    yield emails
    if not emails or not settings.DATABASE_URL:
        return
    session_factory = get_session_factory()
    async with session_factory() as session:
        await session.execute(delete(User).where(User.email.in_(emails)))
        await session.commit()


async def _register_and_login(
    client: AsyncClient,
    email: str,
    password: str = "StrongPassword1",
) -> tuple[str, str, str]:
    """Register and log in a user, returning (user_id, access_token, refresh_cookie)."""
    reg = await client.post(
        "/api/v1/auth/register",
        json={
            "full_name": "Logout Test User",
            "email": email,
            "password": password,
            "confirm_password": password,
        },
    )
    assert reg.status_code == 201
    user_id = reg.json()["user"]["id"]

    login = await client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": password},
    )
    assert login.status_code == 200
    cookie = login.cookies.get(settings.REFRESH_COOKIE_NAME)
    assert cookie
    return user_id, login.json()["access_token"], cookie


async def test_logout_revokes_session_clears_cookie_and_blocks_refresh(
    cleanup_logout_users: list[str],
) -> None:
    """Verify logout revokes the session, clears cookie, and blocks refresh reuse."""
    if not settings.DATABASE_URL:
        pytest.skip("DATABASE_URL is not configured.")

    email = f"logout-ok-{uuid.uuid4().hex[:8]}@example.com"
    cleanup_logout_users.append(email)

    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url="http://testserver",
    ) as client:
        _, _, cookie = await _register_and_login(client, email)

        client.cookies.set(settings.REFRESH_COOKIE_NAME, cookie)
        logout_res = await client.post("/api/v1/auth/logout")
        assert logout_res.status_code == 200
        assert logout_res.json() == {"message": "Logged out successfully."}
        assert f'{settings.REFRESH_COOKIE_NAME}=""' in logout_res.headers.get("set-cookie", "")

        refresh_res = await client.post("/api/v1/auth/refresh")
        assert refresh_res.status_code == 401
        assert refresh_res.json()["error"] == "refresh_token_reused"

    session_factory = get_session_factory()
    async with session_factory() as db:
        auth_session = (
            await db.execute(
                select(AuthSession).where(
                    AuthSession.token_hash == hash_refresh_token(cookie)
                )
            )
        ).scalar_one()
        assert auth_session.revoked_at is not None


async def test_logout_with_missing_or_invalid_cookie_is_idempotent() -> None:
    """Verify logout with missing or unknown cookie still returns 200 and clears cookie."""
    if not settings.DATABASE_URL:
        pytest.skip("DATABASE_URL is not configured.")

    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url="http://testserver",
    ) as client:
        missing_res = await client.post("/api/v1/auth/logout")
        assert missing_res.status_code == 200
        assert f'{settings.REFRESH_COOKIE_NAME}=""' in missing_res.headers.get("set-cookie", "")

        client.cookies.set(settings.REFRESH_COOKIE_NAME, "nonexistent-refresh-token")
        invalid_res = await client.post("/api/v1/auth/logout")
        assert invalid_res.status_code == 200
        assert f'{settings.REFRESH_COOKIE_NAME}=""' in invalid_res.headers.get("set-cookie", "")


async def test_logout_after_session_expiration(
    cleanup_logout_users: list[str],
) -> None:
    """Verify logout after session expiration revokes the session and clears cookie."""
    if not settings.DATABASE_URL:
        pytest.skip("DATABASE_URL is not configured.")

    email = f"logout-exp-{uuid.uuid4().hex[:8]}@example.com"
    cleanup_logout_users.append(email)

    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url="http://testserver",
    ) as client:
        _, _, cookie = await _register_and_login(client, email)

        session_factory = get_session_factory()
        async with session_factory() as db:
            await db.execute(
                update(AuthSession)
                .where(AuthSession.token_hash == hash_refresh_token(cookie))
                .values(expires_at=datetime.now(UTC) - timedelta(hours=1))
            )
            await db.commit()

        client.cookies.set(settings.REFRESH_COOKIE_NAME, cookie)
        logout_res = await client.post("/api/v1/auth/logout")

    assert logout_res.status_code == 200
    assert f'{settings.REFRESH_COOKIE_NAME}=""' in logout_res.headers.get("set-cookie", "")

    async with session_factory() as db:
        auth_session = (
            await db.execute(
                select(AuthSession).where(
                    AuthSession.token_hash == hash_refresh_token(cookie)
                )
            )
        ).scalar_one()
        assert auth_session.revoked_at is not None


async def test_logout_all_revokes_all_user_sessions_and_isolates_other_users(
    cleanup_logout_users: list[str],
) -> None:
    """Verify logout-all revokes all sessions for the current user without affecting others."""
    if not settings.DATABASE_URL:
        pytest.skip("DATABASE_URL is not configured.")

    email_a = f"logout-all-a-{uuid.uuid4().hex[:8]}@example.com"
    email_b = f"logout-all-b-{uuid.uuid4().hex[:8]}@example.com"
    cleanup_logout_users.extend([email_a, email_b])

    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url="http://testserver",
    ) as client:
        unauth_res = await client.post("/api/v1/auth/logout-all")
        assert unauth_res.status_code == 401

        user_a_id, access_a, cookie_a1 = await _register_and_login(client, email_a)
        login_a2 = await client.post(
            "/api/v1/auth/login",
            json={"email": email_a, "password": "StrongPassword1"},
        )
        cookie_a2 = login_a2.cookies.get(settings.REFRESH_COOKIE_NAME)
        assert cookie_a2

        _, _, cookie_b = await _register_and_login(client, email_b)

        client.cookies.set(settings.REFRESH_COOKIE_NAME, cookie_a1)
        logout_all_res = await client.post(
            "/api/v1/auth/logout-all",
            headers={"Authorization": f"Bearer {access_a}"},
        )
        assert logout_all_res.status_code == 200
        assert logout_all_res.json() == {"message": "Logged out from all sessions."}
        assert f'{settings.REFRESH_COOKIE_NAME}=""' in logout_all_res.headers.get("set-cookie", "")

        # Both of User A's sessions must fail refresh
        for cookie_a in (cookie_a1, cookie_a2):
            client.cookies.set(settings.REFRESH_COOKIE_NAME, cookie_a)
            res_a = await client.post("/api/v1/auth/refresh")
            assert res_a.status_code == 401
            assert res_a.json()["error"] == "refresh_token_reused"

        # User B's session must remain unaffected
        client.cookies.set(settings.REFRESH_COOKIE_NAME, cookie_b)
        res_b = await client.post("/api/v1/auth/refresh")
        assert res_b.status_code == 200
        assert res_b.json()["access_token"]

    session_factory = get_session_factory()
    async with session_factory() as db:
        active_a = (
            await db.execute(
                select(AuthSession).where(
                    AuthSession.user_id == uuid.UUID(user_a_id),
                    AuthSession.revoked_at.is_(None),
                )
            )
        ).scalars().all()
        assert active_a == []
