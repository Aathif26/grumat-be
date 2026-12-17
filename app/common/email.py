import logging
from dataclasses import dataclass
from typing import Protocol

from app.core.config import settings

logger = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class SentEmail:
    """In-memory representation of an email dispatched in development/testing."""

    to_email: str
    subject: str
    reset_link: str


class EmailService(Protocol):
    """Abstraction for transactional email delivery."""

    async def send_password_reset_email(self, *, to_email: str, reset_link: str) -> None:
        """Send a password reset link to the specified recipient."""
        ...


class DevEmailService:
    """Development-only email backend that captures emails without logging tokens."""

    def __init__(self) -> None:
        self.outbox: list[SentEmail] = []

    async def send_password_reset_email(self, *, to_email: str, reset_link: str) -> None:
        """Store password reset email in memory for local development and tests."""
        self.outbox.append(
            SentEmail(
                to_email=to_email,
                subject="Reset your grumat password",
                reset_link=reset_link,
            )
        )
        if settings.is_development:
            logger.info("Queued development password reset email for %s", to_email)


class NoopEmailService:
    """Fallback email backend that safely suppresses delivery without logging secrets."""

    async def send_password_reset_email(self, *, to_email: str, reset_link: str) -> None:
        """No-op email delivery placeholder until production SMTP/provider is wired."""
        return None


_dev_email_service = DevEmailService()
_noop_email_service = NoopEmailService()


def get_email_service() -> EmailService:
    """Return the configured email service backend."""
    if not settings.is_production and settings.EMAIL_BACKEND == "dev":
        return _dev_email_service
    return _noop_email_service
