"""Sending email.

Only transport lives here: who to send to, and how it leaves the machine.
What the message says belongs to the feature that sends it.

Development uses the console backend, which logs the message instead of
sending it, so the whole flow can be built and tested without a mail provider,
a verified domain, or DNS records. Swapping in a real provider later means
adding one class and changing EMAIL_BACKEND.
"""

import logging

from app.core.config import settings

logger = logging.getLogger(__name__)


class EmailSender:
    """What every backend implements."""

    async def send(self, *, to: str, subject: str, body: str) -> None:
        raise NotImplementedError


class ConsoleEmailSender(EmailSender):
    """Writes the email to the log instead of sending it.

    The OTP code is visible in your terminal, which is the point during
    development. Never use this outside local development: it means password
    reset codes are printed in plain text wherever logs are collected.
    """

    async def send(self, *, to: str, subject: str, body: str) -> None:
        logger.info(
            "\n"
            "----- EMAIL (not actually sent) -----\n"
            "From:    %s\n"
            "To:      %s\n"
            "Subject: %s\n"
            "\n"
            "%s\n"
            "------------------------------------",
            settings.EMAIL_FROM,
            to,
            subject,
            body,
        )


def get_email_sender() -> EmailSender:
    """Pick a backend from settings.

    Later: "ses" and "smtp" branches return their own EmailSender subclass.
    Nothing that sends email needs to change when that happens.
    """
    if settings.EMAIL_BACKEND == "console":
        return ConsoleEmailSender()

    raise ValueError(f"Unknown EMAIL_BACKEND: {settings.EMAIL_BACKEND!r}")


email_sender = get_email_sender()
