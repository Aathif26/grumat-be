import hashlib
import hmac
import secrets
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import jwt
from fastapi import status
from jwt.exceptions import InvalidTokenError as PyJWTError
from pwdlib import PasswordHash
from pwdlib.exceptions import UnknownHashError
from pwdlib.hashers.argon2 import Argon2Hasher

from app.core.config import settings
from app.core.exceptions import AppException

_password_hasher = PasswordHash((Argon2Hasher(),))


class InvalidTokenError(AppException):
    """Raised when an access token is missing, malformed, expired, or invalid."""

    def __init__(self, message: str = "Could not validate credentials.") -> None:
        super().__init__(
            message=message,
            status_code=status.HTTP_401_UNAUTHORIZED,
            error="invalid_token",
        )


def hash_password(password: str) -> str:
    """Hash a plaintext password using Argon2id."""
    return _password_hasher.hash(password)


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verify a plaintext password against a stored Argon2id hash."""
    if not plain_password or not hashed_password:
        return False
    try:
        return _password_hasher.verify(plain_password, hashed_password)
    except UnknownHashError:
        return False


def _resolve_secret_key(secret_key: str | None) -> str:
    """Return the signing key or raise if it is not configured."""
    resolved = secret_key if secret_key is not None else settings.SECRET_KEY
    if not resolved or not resolved.strip():
        raise RuntimeError("SECRET_KEY is not configured.")
    return resolved


def create_access_token(
    subject: str | uuid.UUID,
    *,
    expires_delta: timedelta | None = None,
    secret_key: str | None = None,
    algorithm: str | None = None,
    additional_claims: dict[str, Any] | None = None,
) -> str:
    """Create a signed JWT access token for the given subject."""
    key = _resolve_secret_key(secret_key)
    algo = algorithm or settings.JWT_ALGORITHM
    now = datetime.now(UTC)
    expire = now + (expires_delta or timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES))

    payload: dict[str, Any] = {
        "sub": str(subject),
        "iat": now,
        "exp": expire,
        "jti": str(uuid.uuid4()),
        "type": "access",
    }
    if additional_claims:
        payload.update(additional_claims)

    return jwt.encode(payload, key, algorithm=algo)


def decode_access_token(
    token: str,
    *,
    secret_key: str | None = None,
    algorithm: str | None = None,
) -> dict[str, Any]:
    """Decode and validate a JWT access token, returning its claims."""
    key = _resolve_secret_key(secret_key)
    algo = algorithm or settings.JWT_ALGORITHM

    try:
        payload: dict[str, Any] = jwt.decode(
            token,
            key,
            algorithms=[algo],
            options={"require": ["sub", "iat", "exp", "jti"]},
        )
    except PyJWTError as exc:
        raise InvalidTokenError("Invalid or expired access token.") from exc

    if payload.get("type") != "access":
        raise InvalidTokenError("Invalid token type.")

    return payload


def generate_refresh_token(nbytes: int = 48) -> str:
    """Generate a cryptographically secure random opaque refresh token."""
    return secrets.token_urlsafe(nbytes)


def hash_refresh_token(token: str) -> str:
    """Return the SHA-256 hex digest of an opaque refresh token."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def verify_refresh_token(plain_token: str, expected_token_hash: str) -> bool:
    """Verify a plaintext refresh token against a stored SHA-256 hash in constant time."""
    if not plain_token or not expected_token_hash:
        return False
    actual_hash = hash_refresh_token(plain_token)
    return hmac.compare_digest(actual_hash, expected_token_hash)


def get_refresh_token_expiry(expires_delta: timedelta | None = None) -> datetime:
    """Compute the UTC expiration timestamp for a new refresh token session."""
    return datetime.now(UTC) + (
        expires_delta or timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS)
    )


def generate_password_reset_token(nbytes: int = 48) -> str:
    """Generate a cryptographically secure random password reset token."""
    return secrets.token_urlsafe(nbytes)


def hash_password_reset_token(token: str) -> str:
    """Return the SHA-256 hex digest of a password reset token."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def get_password_reset_expiry(expires_delta: timedelta | None = None) -> datetime:
    """Compute the UTC expiration timestamp for a password reset token."""
    return datetime.now(UTC) + (
        expires_delta or timedelta(minutes=settings.PASSWORD_RESET_TOKEN_EXPIRE_MINUTES)
    )
