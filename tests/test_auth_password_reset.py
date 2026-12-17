import uuid
from collections.abc import AsyncGenerator
from datetime import UTC, datetime, timedelta
from urllib.parse import parse_qs, urlparse

import pytest
from app.common.email import DevEmailService, get_email_service
from app.core.config import settings
from app.core.security import hash_password_reset_token
from app.db.session import get_session_factory
from app.main import app
from app.modules.auth.models import AuthSession, PasswordResetToken
from app.modules.users.models import User
from httpx import ASGITransport, AsyncClient
from sqlalchemy import delete, select, update


@pytest.fixture
async def cleanup_reset_users() -> AsyncGenerator[list[str], None]:
    """Track test email addresses and remove their records after each test."""
    emails: list[str] = []
    yield emails
    if not emails or not settings.DATABASE_URL:
        return
    session_factory = get_session_factory()
    async with session_factory() as session:
        await session.execute(delete(User).where(User.email.in_(emails)))
        await session.commit()


@pytest.fixture
def dev_email_outbox() -> DevEmailService:
    """Provide a clean DevEmailService instance for capturing reset emails."""
    service = DevEmailService()
    app.dependency_overrides[get_email_service] = lambda: service
    yield service
    app.dependency_overrides.pop(get_email_service, None)


def _extract_token(reset_link: str) -> str:
    """Extract the raw token query parameter from a reset link."""
    parsed = urlparse(reset_link)
    return parse_qs(parsed.query)["token"][0]


async def _register_and_login(
    client: AsyncClient,
    email: str,
    password: str = "OldPassword1",
) -> tuple[str, str]:
    """Register and log in a user, returning (user_id, refresh_cookie)."""
    reg = await client.post(
        "/api/v1/auth/register",
        json={
            "full_name": "Reset Test User",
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


async def test_forgot_and_reset_password_full_flow(
    dev_email_outbox: DevEmailService,
    cleanup_reset_users: list[str],
) -> None:
    """Verify forgot/reset password updates password, revokes sessions, and blocks reuse."""
    if not settings.DATABASE_URL:
        pytest.skip("DATABASE_URL is not configured.")

    email = f"reset-flow-{uuid.uuid4().hex[:8]}@example.com"
    cleanup_reset_users.append(email)

    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url="http://testserver",
    ) as client:
        user_id, old_refresh_cookie = await _register_and_login(client, email)

        forgot_res = await client.post(
            "/api/v1/auth/forgot-password",
            json={"email": f"  {email.upper()}  "},
        )
        assert forgot_res.status_code == 200
        assert forgot_res.json() == {
            "message": "If an account with that email exists, a password reset link has been sent."
        }
        assert len(dev_email_outbox.outbox) == 1
        sent = dev_email_outbox.outbox[0]
        assert sent.to_email == email
        raw_token = _extract_token(sent.reset_link)
        assert raw_token

        session_factory = get_session_factory()
        async with session_factory() as db:
            stored_token = (
                await db.execute(
                    select(PasswordResetToken).where(
                        PasswordResetToken.user_id == uuid.UUID(user_id)
                    )
                )
            ).scalar_one()
            assert stored_token.token_hash == hash_password_reset_token(raw_token)
            assert stored_token.token_hash != raw_token
            assert stored_token.used_at is None

        reset_res = await client.post(
            "/api/v1/auth/reset-password",
            json={
                "token": raw_token,
                "new_password": "NewStrongPassword2",
                "confirm_password": "NewStrongPassword2",
            },
        )
        assert reset_res.status_code == 200
        assert reset_res.json() == {"message": "Password has been reset successfully."}

        # Reusing the same reset token must fail
        reuse_res = await client.post(
            "/api/v1/auth/reset-password",
            json={
                "token": raw_token,
                "new_password": "AnotherPassword3",
                "confirm_password": "AnotherPassword3",
            },
        )
        assert reuse_res.status_code == 400
        assert reuse_res.json()["error"] == "invalid_reset_token"

        # Old password must be rejected
        old_login = await client.post(
            "/api/v1/auth/login",
            json={"email": email, "password": "OldPassword1"},
        )
        assert old_login.status_code == 401

        # New password must be accepted
        new_login = await client.post(
            "/api/v1/auth/login",
            json={"email": email, "password": "NewStrongPassword2"},
        )
        assert new_login.status_code == 200

        # Old refresh session must have been revoked
        client.cookies.set(settings.REFRESH_COOKIE_NAME, old_refresh_cookie)
        old_refresh_res = await client.post("/api/v1/auth/refresh")
        assert old_refresh_res.status_code == 401
        assert old_refresh_res.json()["error"] == "refresh_token_reused"

    async with session_factory() as db:
        active_sessions = (
            await db.execute(
                select(AuthSession).where(
                    AuthSession.user_id == uuid.UUID(user_id),
                    AuthSession.revoked_at.is_(None),
                )
            )
        ).scalars().all()
        # Only the new login after password reset should be active
        assert len(active_sessions) == 1


async def test_forgot_password_unknown_email_returns_generic_response(
    dev_email_outbox: DevEmailService,
) -> None:
    """Verify unknown email returns the same generic 200 response without sending email."""
    if not settings.DATABASE_URL:
        pytest.skip("DATABASE_URL is not configured.")

    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url="http://testserver",
    ) as client:
        response = await client.post(
            "/api/v1/auth/forgot-password",
            json={"email": f"unknown-{uuid.uuid4().hex[:8]}@example.com"},
        )

    assert response.status_code == 200
    assert response.json() == {
        "message": "If an account with that email exists, a password reset link has been sent."
    }
    assert dev_email_outbox.outbox == []


async def test_reset_password_rejects_invalid_and_expired_tokens(
    dev_email_outbox: DevEmailService,
    cleanup_reset_users: list[str],
) -> None:
    """Verify invalid and expired reset tokens are rejected with 400."""
    if not settings.DATABASE_URL:
        pytest.skip("DATABASE_URL is not configured.")

    email = f"reset-exp-{uuid.uuid4().hex[:8]}@example.com"
    cleanup_reset_users.append(email)

    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url="http://testserver",
    ) as client:
        invalid_res = await client.post(
            "/api/v1/auth/reset-password",
            json={
                "token": "invalid-reset-token",
                "new_password": "NewStrongPassword2",
                "confirm_password": "NewStrongPassword2",
            },
        )
        assert invalid_res.status_code == 400
        assert invalid_res.json()["error"] == "invalid_reset_token"

        await _register_and_login(client, email)
        await client.post("/api/v1/auth/forgot-password", json={"email": email})
        raw_token = _extract_token(dev_email_outbox.outbox[0].reset_link)

        session_factory = get_session_factory()
        async with session_factory() as db:
            await db.execute(
                update(PasswordResetToken)
                .where(PasswordResetToken.token_hash == hash_password_reset_token(raw_token))
                .values(expires_at=datetime.now(UTC) - timedelta(minutes=5))
            )
            await db.commit()

        expired_res = await client.post(
            "/api/v1/auth/reset-password",
            json={
                "token": raw_token,
                "new_password": "NewStrongPassword2",
                "confirm_password": "NewStrongPassword2",
            },
        )
        assert expired_res.status_code == 400
        assert expired_res.json()["error"] == "invalid_reset_token"
