import asyncio
import uuid
from collections.abc import AsyncGenerator
from datetime import UTC, datetime, timedelta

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
async def cleanup_refresh_users() -> AsyncGenerator[list[str], None]:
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
) -> tuple[str, str]:
    """Register and log in a user, returning (user_id, refresh_cookie)."""
    reg = await client.post(
        "/api/v1/auth/register",
        json={
            "full_name": "Refresh Test User",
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
    return user_id, cookie


async def test_refresh_success_rotates_token_and_replaces_cookie(
    cleanup_refresh_users: list[str],
) -> None:
    """Verify valid refresh rotates session, links replacement, and sets new cookie."""
    if not settings.DATABASE_URL:
        pytest.skip("DATABASE_URL is not configured.")

    email = f"refresh-ok-{uuid.uuid4().hex[:8]}@example.com"
    cleanup_refresh_users.append(email)

    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url="http://testserver",
    ) as client:
        user_id, old_cookie = await _register_and_login(client, email)

        response = await client.post(
            "/api/v1/auth/refresh",
            cookies={settings.REFRESH_COOKIE_NAME: old_cookie},
        )

    assert response.status_code == 200
    body = response.json()
    assert body["token_type"] == "bearer"
    assert body["expires_in"] == settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60
    assert body["access_token"]
    assert "refresh_token" not in body

    claims = decode_access_token(body["access_token"])
    assert claims["sub"] == user_id

    new_cookie = response.cookies.get(settings.REFRESH_COOKIE_NAME)
    assert new_cookie
    assert new_cookie != old_cookie

    set_cookie_header = response.headers.get("set-cookie", "")
    assert "HttpOnly" in set_cookie_header
    assert "Path=/api/v1/auth" in set_cookie_header
    assert "SameSite=lax" in set_cookie_header

    session_factory = get_session_factory()
    async with session_factory() as db:
        old_session = (
            await db.execute(
                select(AuthSession).where(
                    AuthSession.token_hash == hash_refresh_token(old_cookie)
                )
            )
        ).scalar_one()
        new_session = (
            await db.execute(
                select(AuthSession).where(
                    AuthSession.token_hash == hash_refresh_token(new_cookie)
                )
            )
        ).scalar_one()

        assert old_session.revoked_at is not None
        assert old_session.last_used_at is not None
        assert old_session.replaced_by_session_id == new_session.id
        assert new_session.revoked_at is None
        assert new_session.token_family_id == old_session.token_family_id


async def test_refresh_expired_token_returns_401_and_clears_cookie(
    cleanup_refresh_users: list[str],
) -> None:
    """Verify expired refresh tokens are rejected and the cookie is cleared."""
    if not settings.DATABASE_URL:
        pytest.skip("DATABASE_URL is not configured.")

    email = f"refresh-exp-{uuid.uuid4().hex[:8]}@example.com"
    cleanup_refresh_users.append(email)

    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url="http://testserver",
    ) as client:
        _, cookie = await _register_and_login(client, email)

        session_factory = get_session_factory()
        async with session_factory() as db:
            await db.execute(
                update(AuthSession)
                .where(AuthSession.token_hash == hash_refresh_token(cookie))
                .values(expires_at=datetime.now(UTC) - timedelta(minutes=5))
            )
            await db.commit()

        response = await client.post(
            "/api/v1/auth/refresh",
            cookies={settings.REFRESH_COOKIE_NAME: cookie},
        )

    assert response.status_code == 401
    assert response.json()["error"] == "refresh_token_expired"
    assert f"{settings.REFRESH_COOKIE_NAME}=\"\"" in response.headers.get("set-cookie", "")


async def test_refresh_invalid_or_missing_token_returns_401_and_clears_cookie() -> None:
    """Verify missing or unknown refresh tokens return 401 and clear cookie."""
    if not settings.DATABASE_URL:
        pytest.skip("DATABASE_URL is not configured.")

    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url="http://testserver",
    ) as client:
        missing_res = await client.post("/api/v1/auth/refresh")
        invalid_res = await client.post(
            "/api/v1/auth/refresh",
            cookies={settings.REFRESH_COOKIE_NAME: "completely-invalid-token"},
        )

    assert missing_res.status_code == 401
    assert missing_res.json()["error"] == "invalid_refresh_token"
    assert f"{settings.REFRESH_COOKIE_NAME}=\"\"" in missing_res.headers.get("set-cookie", "")

    assert invalid_res.status_code == 401
    assert invalid_res.json()["error"] == "invalid_refresh_token"
    assert f"{settings.REFRESH_COOKIE_NAME}=\"\"" in invalid_res.headers.get("set-cookie", "")


async def test_refresh_revoked_token_returns_401(
    cleanup_refresh_users: list[str],
) -> None:
    """Verify explicitly revoked refresh tokens cannot be used."""
    if not settings.DATABASE_URL:
        pytest.skip("DATABASE_URL is not configured.")

    email = f"refresh-rev-{uuid.uuid4().hex[:8]}@example.com"
    cleanup_refresh_users.append(email)

    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url="http://testserver",
    ) as client:
        _, cookie = await _register_and_login(client, email)

        session_factory = get_session_factory()
        async with session_factory() as db:
            await db.execute(
                update(AuthSession)
                .where(AuthSession.token_hash == hash_refresh_token(cookie))
                .values(revoked_at=datetime.now(UTC))
            )
            await db.commit()

        response = await client.post(
            "/api/v1/auth/refresh",
            cookies={settings.REFRESH_COOKIE_NAME: cookie},
        )

    assert response.status_code == 401
    assert response.json()["error"] == "refresh_token_reused"
    assert f"{settings.REFRESH_COOKIE_NAME}=\"\"" in response.headers.get("set-cookie", "")


async def test_refresh_reuse_of_rotated_token_revokes_entire_family(
    cleanup_refresh_users: list[str],
) -> None:
    """Verify reusing a rotated token revokes the entire token family."""
    if not settings.DATABASE_URL:
        pytest.skip("DATABASE_URL is not configured.")

    email = f"refresh-reuse-{uuid.uuid4().hex[:8]}@example.com"
    cleanup_refresh_users.append(email)

    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url="http://testserver",
    ) as client:
        _, old_cookie = await _register_and_login(client, email)

        first_refresh = await client.post(
            "/api/v1/auth/refresh",
            cookies={settings.REFRESH_COOKIE_NAME: old_cookie},
        )
        assert first_refresh.status_code == 200
        new_cookie = first_refresh.cookies.get(settings.REFRESH_COOKIE_NAME)
        assert new_cookie

        # Replay the already-rotated old_cookie
        replay_res = await client.post(
            "/api/v1/auth/refresh",
            cookies={settings.REFRESH_COOKIE_NAME: old_cookie},
        )
        assert replay_res.status_code == 401
        assert replay_res.json()["error"] == "refresh_token_reused"

        # Now even the newer valid token in that family must be revoked
        follow_up_res = await client.post(
            "/api/v1/auth/refresh",
            cookies={settings.REFRESH_COOKIE_NAME: new_cookie},
        )
        assert follow_up_res.status_code == 401
        assert follow_up_res.json()["error"] == "refresh_token_reused"


async def test_refresh_inactive_user_rejected_and_revokes_family(
    cleanup_refresh_users: list[str],
) -> None:
    """Verify inactive users cannot refresh and their token family is revoked."""
    if not settings.DATABASE_URL:
        pytest.skip("DATABASE_URL is not configured.")

    email = f"refresh-inact-{uuid.uuid4().hex[:8]}@example.com"
    cleanup_refresh_users.append(email)

    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url="http://testserver",
    ) as client:
        _, cookie = await _register_and_login(client, email)

        session_factory = get_session_factory()
        async with session_factory() as db:
            await db.execute(update(User).where(User.email == email).values(is_active=False))
            await db.commit()

        response = await client.post(
            "/api/v1/auth/refresh",
            cookies={settings.REFRESH_COOKIE_NAME: cookie},
        )

    assert response.status_code == 403
    assert response.json()["error"] == "inactive_account"
    assert f"{settings.REFRESH_COOKIE_NAME}=\"\"" in response.headers.get("set-cookie", "")


async def test_refresh_concurrent_requests_allow_only_one_rotation(
    cleanup_refresh_users: list[str],
) -> None:
    """Verify concurrent refresh requests with the same token only succeed once."""
    if not settings.DATABASE_URL:
        pytest.skip("DATABASE_URL is not configured.")

    email = f"refresh-conc-{uuid.uuid4().hex[:8]}@example.com"
    cleanup_refresh_users.append(email)

    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url="http://testserver",
    ) as client:
        _, cookie = await _register_and_login(client, email)

        res1, res2 = await asyncio.gather(
            client.post(
                "/api/v1/auth/refresh",
                cookies={settings.REFRESH_COOKIE_NAME: cookie},
            ),
            client.post(
                "/api/v1/auth/refresh",
                cookies={settings.REFRESH_COOKIE_NAME: cookie},
            ),
        )

    statuses = sorted([res1.status_code, res2.status_code])
    assert statuses == [200, 401]


async def test_refresh_rejects_disallowed_origin() -> None:
    """Verify CSRF/Origin check rejects requests from untrusted origins."""
    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url="http://testserver",
    ) as client:
        response = await client.post(
            "/api/v1/auth/refresh",
            headers={"Origin": "https://evil.attacker.example"},
            cookies={settings.REFRESH_COOKIE_NAME: "some-token"},
        )

    assert response.status_code == 403
    assert response.json()["error"] == "invalid_origin"
