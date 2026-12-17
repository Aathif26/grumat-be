import re

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator, model_validator

from app.modules.users.schemas import UserRead

_UPPERCASE_RE = re.compile(r"[A-Z]")
_LOWERCASE_RE = re.compile(r"[a-z]")
_DIGIT_RE = re.compile(r"\d")


def _validate_password_strength(value: str) -> str:
    """Enforce baseline password complexity requirements."""
    if not _UPPERCASE_RE.search(value):
        raise ValueError("Password must contain at least one uppercase letter.")
    if not _LOWERCASE_RE.search(value):
        raise ValueError("Password must contain at least one lowercase letter.")
    if not _DIGIT_RE.search(value):
        raise ValueError("Password must contain at least one digit.")
    return value


class RegisterRequest(BaseModel):
    """Request schema for user registration."""

    model_config = ConfigDict(extra="forbid")

    full_name: str = Field(min_length=1, max_length=255)
    email: EmailStr
    password: str = Field(min_length=8, max_length=128)
    confirm_password: str = Field(min_length=8, max_length=128)

    @field_validator("full_name")
    @classmethod
    def validate_full_name(cls, value: str) -> str:
        """Strip whitespace and ensure full_name is not blank."""
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Full name cannot be blank.")
        return cleaned

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: EmailStr) -> str:
        """Normalize email addresses to lowercase without surrounding whitespace."""
        return str(value).strip().lower()

    @field_validator("password")
    @classmethod
    def validate_password_strength(cls, value: str) -> str:
        """Enforce baseline password complexity requirements."""
        return _validate_password_strength(value)

    @model_validator(mode="after")
    def validate_passwords_match(self) -> "RegisterRequest":
        """Ensure password and confirm_password match."""
        if self.password != self.confirm_password:
            raise ValueError("Passwords do not match.")
        return self


class TokenPairResponse(BaseModel):
    """Access and refresh token pair response schema."""

    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in: int


class RegisterResponse(TokenPairResponse):
    """Registration response containing the safe user record and immediate token pair."""

    user: UserRead


class LoginRequest(BaseModel):
    """Request schema for user login."""

    model_config = ConfigDict(extra="forbid")

    email: EmailStr
    password: str = Field(min_length=1, max_length=128)

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: EmailStr) -> str:
        """Normalize email addresses to lowercase without surrounding whitespace."""
        return str(value).strip().lower()


class LoginResponse(BaseModel):
    """Login response with access token and safe user info (refresh token is HttpOnly cookie)."""

    access_token: str
    token_type: str = "bearer"
    expires_in: int
    user: UserRead


class RefreshResponse(BaseModel):
    """Refresh response returning a rotated access token (refresh token is HttpOnly cookie)."""

    access_token: str
    token_type: str = "bearer"
    expires_in: int


class ForgotPasswordRequest(BaseModel):
    """Request schema for initiating password recovery."""

    model_config = ConfigDict(extra="forbid")

    email: EmailStr

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: EmailStr) -> str:
        """Normalize email addresses to lowercase without surrounding whitespace."""
        return str(value).strip().lower()


class ResetPasswordRequest(BaseModel):
    """Request schema for completing password recovery with a reset token."""

    model_config = ConfigDict(extra="forbid")

    token: str = Field(min_length=1, max_length=512)
    new_password: str = Field(min_length=8, max_length=128)
    confirm_password: str = Field(min_length=8, max_length=128)

    @field_validator("new_password")
    @classmethod
    def validate_new_password_strength(cls, value: str) -> str:
        """Enforce baseline password complexity requirements."""
        return _validate_password_strength(value)

    @model_validator(mode="after")
    def validate_passwords_match(self) -> "ResetPasswordRequest":
        """Ensure new_password and confirm_password match."""
        if self.new_password != self.confirm_password:
            raise ValueError("Passwords do not match.")
        return self
