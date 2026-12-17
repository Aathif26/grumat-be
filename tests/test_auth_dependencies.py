import uuid
from collections.abc import AsyncGenerator
from dataclasses import dataclass
from datetime import timedelta

import pytest
from app.api.deps import CurrentUser
from app.core.authorization import assert_owner
from app.core.config import settings
from app.core.exceptions import register_exception_handlers
from app.core.security import create_access_token
from app.db.session import get_session_factory
from app.main import app
from app.modules.users.models import User
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from sqlalchemy import delete, update


@dataclass(frozen=True, slots=True)
class _SampleStudyResource:
    """Sample private domain record owned by an individual user."""

    id: uuid.UUID
    user_id: uuid.UUID
    title: str


@pytest.fixture
async def cleanup_dep_users() -> AsyncGenerator[list[str], None]:
    """Track test email addresses and remove their records after each test."""
    emails: list[str] = []
    yield emails
    if not emails or not settings.DATABASE_URL:
        return
    session_factory = get_session_factory()
    async with session_factory() as session:
        await session.execute(delete(User).where(User.email.in_(emails)))
        await session.commit()


async def _register_user(email: str) -> tuple[uuid.UUID, str]:
    """Register a user via the main app and return (user_id, access_token)."""
    async with AsyncClient(
        transport=ASGITransport(app=app),
        base_url="http://testserver",
    ) as client:
        res = await client.post(
            "/api/v1/auth/register",
            json={
                "full_name": "Deps Test User",
                "email": email,
                "password": "StrongPassword1",
                "confirm_password": "StrongPassword1",
            },
        )
        assert res.status_code == 201
        body = res.json()
        return uuid.UUID(body["user"]["id"]), body["access_token"]


def _build_protected_test_app(
    store: dict[uuid.UUID, _SampleStudyResource],
) -> FastAPI:
    """Build an isolated FastAPI app demonstrating CurrentUser + ownership checks."""
    test_app = FastAPI()
    register_exception_handlers(test_app)

    @test_app.get("/study-resources/{resource_id}")
    async def get_study_resource(
        resource_id: uuid.UUID,
        current_user: CurrentUser,
    ) -> dict[str, str]:
        record = assert_owner(
            store.get(resource_id),
            current_user.id,
            resource_name="Study resource",
        )
        return {
            "id": str(record.id),
            "user_id": str(record.user_id),
            "title": record.title,
        }

    return test_app


async def test_current_user_and_ownership_isolation(
    cleanup_dep_users: list[str],
) -> None:
    """Verify valid access succeeds for owner and blocks cross-user access."""
    if not settings.DATABASE_URL:
        pytest.skip("DATABASE_URL is not configured.")

    email_a = f"dep-a-{uuid.uuid4().hex[:8]}@example.com"
    email_b = f"dep-b-{uuid.uuid4().hex[:8]}@example.com"
    cleanup_dep_users.extend([email_a, email_b])

    user_a_id, token_a = await _register_user(email_a)
    user_b_id, token_b = await _register_user(email_b)

    res_a_id = uuid.uuid4()
    res_b_id = uuid.uuid4()
    store = {
        res_a_id: _SampleStudyResource(id=res_a_id, user_id=user_a_id, title="Linear Algebra"),
        res_b_id: _SampleStudyResource(id=res_b_id, user_id=user_b_id, title="Organic Chemistry"),
    }
    test_app = _build_protected_test_app(store)

    async with AsyncClient(
        transport=ASGITransport(app=test_app),
        base_url="http://testserver",
    ) as client:
        ok_res = await client.get(
            f"/study-resources/{res_a_id}",
            headers={"Authorization": f"Bearer {token_a}"},
        )
        assert ok_res.status_code == 200
        assert ok_res.json()["title"] == "Linear Algebra"

        cross_user_res = await client.get(
            f"/study-resources/{res_a_id}",
            headers={"Authorization": f"Bearer {token_b}"},
        )
        assert cross_user_res.status_code == 404
        assert cross_user_res.json() == {
            "error": "not_found",
            "message": "Study resource not found.",
        }


async def test_current_user_rejects_missing_invalid_expired_and_unknown_tokens() -> None:
    """Verify unauthenticated, malformed, expired, and unknown-user tokens return 401."""
    if not settings.DATABASE_URL:
        pytest.skip("DATABASE_URL is not configured.")

    test_app = _build_protected_test_app({})
    resource_id = uuid.uuid4()

    expired_token = create_access_token(
        uuid.uuid4(),
        expires_delta=timedelta(seconds=-5),
    )
    bad_sub_token = create_access_token("not-a-uuid")
    unknown_user_token = create_access_token(uuid.uuid4())

    async with AsyncClient(
        transport=ASGITransport(app=test_app),
        base_url="http://testserver",
    ) as client:
        responses = [
            await client.get(f"/study-resources/{resource_id}"),
            await client.get(
                f"/study-resources/{resource_id}",
                headers={"Authorization": "Basic dXNlcjpwYXNz"},
            ),
            await client.get(
                f"/study-resources/{resource_id}",
                headers={"Authorization": "Bearer invalid.jwt.token"},
            ),
            await client.get(
                f"/study-resources/{resource_id}",
                headers={"Authorization": f"Bearer {expired_token}"},
            ),
            await client.get(
                f"/study-resources/{resource_id}",
                headers={"Authorization": f"Bearer {bad_sub_token}"},
            ),
            await client.get(
                f"/study-resources/{resource_id}",
                headers={"Authorization": f"Bearer {unknown_user_token}"},
            ),
        ]

    for res in responses:
        assert res.status_code == 401
        assert res.json()["error"] == "invalid_token"


async def test_current_user_rejects_inactive_account(
    cleanup_dep_users: list[str],
) -> None:
    """Verify inactive accounts are rejected with 403 inactive_account."""
    if not settings.DATABASE_URL:
        pytest.skip("DATABASE_URL is not configured.")

    email = f"dep-inact-{uuid.uuid4().hex[:8]}@example.com"
    cleanup_dep_users.append(email)
    user_id, token = await _register_user(email)

    session_factory = get_session_factory()
    async with session_factory() as db:
        await db.execute(update(User).where(User.id == user_id).values(is_active=False))
        await db.commit()

    res_id = uuid.uuid4()
    test_app = _build_protected_test_app(
        {res_id: _SampleStudyResource(id=res_id, user_id=user_id, title="Notes")}
    )

    async with AsyncClient(
        transport=ASGITransport(app=test_app),
        base_url="http://testserver",
    ) as client:
        response = await client.get(
            f"/study-resources/{res_id}",
            headers={"Authorization": f"Bearer {token}"},
        )

    assert response.status_code == 403
    assert response.json()["error"] == "inactive_account"
