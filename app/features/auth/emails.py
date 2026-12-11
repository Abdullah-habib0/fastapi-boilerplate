"""The wording of the emails auth sends.

Kept apart from app/integrations/email.py, which only knows how to deliver a
message, not what any particular feature wants to say.
"""

from app.core.config import settings


def password_reset_email(code: str) -> tuple[str, str]:
    subject = "Your password reset code"
    body = (
        f"Your password reset code is {code}.\n\n"
        f"It expires in {settings.OTP_TTL_MINUTES} minutes and can be used once.\n\n"
        "If you did not ask to reset your password, you can ignore this email."
    )
    return subject, body


def email_verification_email(code: str) -> tuple[str, str]:
    subject = "Confirm your email address"
    body = (
        f"Your verification code is {code}.\n\n"
        f"It expires in {settings.OTP_TTL_MINUTES} minutes."
    )
    return subject, body
