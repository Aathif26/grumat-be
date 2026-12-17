import uuid
from collections.abc import AsyncGenerator
from urllib.parse import parse_qs, urlparse

import pytest
from app.common.email import DevEmailService, get_email_service
from app.core.config import settings
from app.core.security import hash_refresh_token
from app.db.session import get_session_factory
from app.main import app
from app.modules.auth.models import AuthSession
from app.modules.users.models import User
from httpx import ASGITransport, AsyncClient
from sqlalchemy import delete, select


@pytest.fixture
async def cleanup_e2e_user() -> AsyncGenerator[list[str], None]:
    """Remove the E2E test user after the journey completes."""
    emails: list[str] = []
    yield emails
    if not emails or not settings.DATABASE_URL:
        return
    session_factory = get_session_factory()
    async with session_factory() as session:
        await session.execute(delete(User).where(User.email.in_(emails)))
        await session.commit()


@pytest.fixture
def e2e_email_outbox() -> GeneratorExit | DevEmailService:  # type: ignore[misc]
    """Capture password reset emails during the E2E journey."""
    service = DevEmailService()
    app.dependency_overrides[get_email_service] = lambda: service
    yield service
    app.dependency_overrides.pop(get_email_service, None)


async def test_complete_authentication_user_journey(
    cleanup_e2e_user: list[str],
    e2e_email_outbox: DevEmailService,
) -> None:
    """Execute the full 16-step Module 1 authentication user journey end-to-end."""
    if not settings.DATABASE_URL:
        pytest.skip("DATABASE_URL is not configured.")

    email = f"e2e-{uuid.uuid4().hex[:8]}@example.com"
    cleanup_e2e_user.append(email)
    initial_password = "InitialPassword1"
    updated_password = "UpdatedPassword2"

    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url="http://testserver",
    ) as client:
        # 1. Register a new user
        reg_res = await client.post(
            "/api/v1/auth/register",
            json={
                "full_name": "E2E Learner",
                "email": email,
                "password": initial_password,
                "confirm_password": initial_password,
            },
        )
        assert reg_res.status_code == 201
        assert reg_res.json()["access_token"]

        # 2. Attempt duplicate registration
        dup_res = await client.post(
            "/api/v1/auth/register",
            json={
                "full_name": "E2E Learner",
                "email": email.upper(),
                "password": initial_password,
                "confirm_password": initial_password,
            },
        )
        assert dup_res.status_code == 409

        # 3. Log in with correct credentials
        login_res = await client.post(
            "/api/v1/auth/login",
            json={"email": email, "password": initial_password},
        )
        assert login_res.status_code == 200
        access_token = login_res.json()["access_token"]
        old_refresh_cookie = login_res.cookies.get(settings.REFRESH_COOKIE_NAME)
        assert old_refresh_cookie

        # 4. Attempt login with incorrect credentials
        bad_login_res = await client.post(
            "/api/v1/auth/login",
            json={"email": email, "password": "WrongPassword1"},
        )
        assert bad_login_res.status_code == 401

        # 5. Access current user information
        me_res = await client.get(
            "/api/v1/users/me",
            headers={"Authorization": f"Bearer {access_token}"},
        )
        assert me_res.status_code == 200
        assert me_res.json()["full_name"] == "E2E Learner"

        # 6. Update profile information
        patch_res = await client.patch(
            "/api/v1/users/me",
            headers={"Authorization": f"Bearer {access_token}"},
            json={"full_name": "E2E Scholar"},
        )
        assert patch_res.status_code == 200
        assert patch_res.json()["full_name"] == "E2E Scholar"

        # 7. Access a protected endpoint again and verify updated profile
        me_after_patch = await client.get(
            "/api/v1/users/me",
            headers={"Authorization": f"Bearer {access_token}"},
        )
        assert me_after_patch.status_code == 200
        assert me_after_patch.json()["full_name"] == "E2E Scholar"

        # 8. Refresh an access token
        client.cookies.set(settings.REFRESH_COOKIE_NAME, old_refresh_cookie)
        refresh_res = await client.post("/api/v1/auth/refresh")
        assert refresh_res.status_code == 200
        new_refresh_cookie = refresh_res.cookies.get(settings.REFRESH_COOKIE_NAME)
        assert new_refresh_cookie
        assert new_refresh_cookie != old_refresh_cookie

        # 9. Verify refresh token rotation in database
        session_factory = get_session_factory()
        async with session_factory() as db:
            old_sess = (
                await db.execute(
                    select(AuthSession).where(
                        AuthSession.token_hash == hash_refresh_token(old_refresh_cookie)
                    )
                )
            ).scalar_one()
            new_sess = (
                await db.execute(
                    select(AuthSession).where(
                        AuthSession.token_hash == hash_refresh_token(new_refresh_cookie)
                    )
                )
            ).scalar_one()
            assert old_sess.revoked_at is not None
            assert old_sess.replaced_by_session_id == new_sess.id
            assert new_sess.revoked_at is None

        # 10. Log out
        client.cookies.set(settings.REFRESH_COOKIE_NAME, new_refresh_cookie)
        logout_res = await client.post("/api/v1/auth/logout")
        assert logout_res.status_code == 200

        # 11. Verify that the revoked refresh token cannot be reused
        client.cookies.set(settings.REFRESH_COOKIE_NAME, new_refresh_cookie)
        reuse_after_logout = await client.post("/api/v1/auth/refresh")
        assert reuse_after_logout.status_code == 401

        # 12. Log in again
        login_again_res = await client.post(
            "/api/v1/auth/login",
            json={"email": email, "password": initial_password},
        )
        assert login_again_res.status_code == 200
        pre_reset_cookie = login_again_res.cookies.get(settings.REFRESH_COOKIE_NAME)
        assert pre_reset_cookie

        # 13. Request password recovery
        forgot_res = await client.post(
            "/api/v1/auth/forgot-password",
            json={"email": email},
        )
        assert forgot_res.status_code == 200
        assert len(e2e_email_outbox.outbox) == 1
        reset_token = parse_qs(urlparse(e2e_email_outbox.outbox[0].reset_link).query)["token"][0]

        # 14. Reset password
        reset_res = await client.post(
            "/api/v1/auth/reset-password",
            json={
                "token": reset_token,
                "new_password": updated_password,
                "confirm_password": updated_password,
            },
        )
        assert reset_res.status_code == 200

        # 15. Verify that old sessions and old password are revoked/rejected
        client.cookies.set(settings.REFRESH_COOKIE_NAME, pre_reset_cookie)
        stale_refresh_res = await client.post("/api/v1/auth/refresh")
        assert stale_refresh_res.status_code == 401

        old_pw_login = await client.post(
            "/api/v1/auth/login",
            json={"email": email, "password": initial_password},
        )
        assert old_pw_login.status_code == 401

        # 16. Log in using the new password and access protected endpoint
        new_pw_login = await client.post(
            "/api/v1/auth/login",
            json={"email": email, "password": updated_password},
        )
        assert new_pw_login.status_code == 200
        final_access_token = new_pw_login.json()["access_token"]
        final_me = await client.get(
            "/api/v1/users/me",
            headers={"Authorization": f"Bearer {final_access_token}"},
        )
        assert final_me.status_code == 200
        assert final_me.json()["full_name"] == "E2E Scholar"
