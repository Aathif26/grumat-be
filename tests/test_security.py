import uuid
from datetime import UTC, datetime, timedelta

import jwt
import pytest
from app.core.config import Settings
from app.core.security import (
    InvalidTokenError,
    create_access_token,
    decode_access_token,
    generate_refresh_token,
    get_refresh_token_expiry,
    hash_password,
    hash_refresh_token,
    verify_password,
    verify_refresh_token,
)
from pydantic import ValidationError

TEST_SECRET = "test-secret-key-that-is-at-least-32-bytes-long"


def test_password_hashing_uses_argon2id_and_unique_salts() -> None:
    """Verify password hashing produces Argon2id hashes with unique salts."""
    password = "StrongStudyPassword!2026"
    hash_one = hash_password(password)
    hash_two = hash_password(password)

    assert hash_one.startswith("$argon2id$")
    assert hash_two.startswith("$argon2id$")
    assert hash_one != hash_two
    assert password not in hash_one


def test_password_verification_succeeds_for_valid_password() -> None:
    """Verify verify_password returns True for the matching plaintext password."""
    password = "CorrectHorseBatteryStaple!"
    hashed = hash_password(password)

    assert verify_password(password, hashed) is True


def test_password_verification_fails_for_invalid_inputs() -> None:
    """Verify verify_password returns False for wrong, empty, or malformed hashes."""
    hashed = hash_password("OriginalPassword123!")

    assert verify_password("WrongPassword123!", hashed) is False
    assert verify_password("", hashed) is False
    assert verify_password("OriginalPassword123!", "") is False
    assert verify_password("OriginalPassword123!", "not-a-valid-hash") is False


def test_access_token_creation_and_decoding() -> None:
    """Verify JWT access tokens include required claims and decode with valid secret."""
    user_id = uuid.uuid4()
    token = create_access_token(
        user_id,
        expires_delta=timedelta(minutes=15),
        secret_key=TEST_SECRET,
        algorithm="HS256",
    )

    payload = decode_access_token(token, secret_key=TEST_SECRET, algorithm="HS256")

    assert payload["sub"] == str(user_id)
    assert payload["type"] == "access"
    assert "iat" in payload
    assert "exp" in payload
    assert uuid.UUID(payload["jti"])


def test_access_token_expiration_raises_invalid_token_error() -> None:
    """Verify expired JWT access tokens are rejected."""
    token = create_access_token(
        uuid.uuid4(),
        expires_delta=timedelta(seconds=-5),
        secret_key=TEST_SECRET,
        algorithm="HS256",
    )

    with pytest.raises(InvalidTokenError):
        decode_access_token(token, secret_key=TEST_SECRET, algorithm="HS256")


def test_invalid_token_verification_cases() -> None:
    """Verify tampered, wrong-secret, malformed, and wrong-type tokens fail validation."""
    token = create_access_token(
        uuid.uuid4(),
        secret_key=TEST_SECRET,
        algorithm="HS256",
    )

    with pytest.raises(InvalidTokenError):
        decode_access_token(
            token,
            secret_key="wrong-secret-key-32-bytes-minimum!!",
            algorithm="HS256",
        )

    with pytest.raises(InvalidTokenError):
        decode_access_token(f"{token}tampered", secret_key=TEST_SECRET, algorithm="HS256")

    with pytest.raises(InvalidTokenError):
        decode_access_token("not.a.jwt", secret_key=TEST_SECRET, algorithm="HS256")

    wrong_type_token = jwt.encode(
        {
            "sub": str(uuid.uuid4()),
            "iat": datetime.now(UTC),
            "exp": datetime.now(UTC) + timedelta(minutes=5),
            "jti": str(uuid.uuid4()),
            "type": "refresh",
        },
        TEST_SECRET,
        algorithm="HS256",
    )
    with pytest.raises(InvalidTokenError):
        decode_access_token(wrong_type_token, secret_key=TEST_SECRET, algorithm="HS256")


def test_refresh_token_generation_hashing_and_verification() -> None:
    """Verify refresh tokens are unique, SHA-256 hashed, and constant-time verified."""
    token_one = generate_refresh_token()
    token_two = generate_refresh_token()

    assert token_one != token_two
    assert len(token_one) >= 48

    digest = hash_refresh_token(token_one)
    assert len(digest) == 64
    assert digest != token_one
    assert verify_refresh_token(token_one, digest) is True
    assert verify_refresh_token(token_two, digest) is False
    assert verify_refresh_token("", digest) is False
    assert verify_refresh_token(token_one, "") is False

    expiry = get_refresh_token_expiry(timedelta(days=7))
    assert expiry > datetime.now(UTC) + timedelta(days=6)


def test_production_requires_strong_secret_key() -> None:
    """Verify production settings reject missing or short SECRET_KEY."""
    with pytest.raises(ValidationError):
        Settings(
            APP_ENV="production",
            DEBUG=False,
            CORS_ORIGINS="https://app.grumat.com",
            SECRET_KEY="too-short",
        )
