"""Issuing and checking one-time codes.

Used by both flows that need a code: password reset and email verification.
The only difference between them is the `purpose` string.
"""

import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.errors import TooManyRequests, Unauthorized
from app.core.security import generate_otp_code, hash_otp_code, verify_otp_code
from app.features.auth.repository import OtpRepository


class OtpPurpose:
    """The values stored in otp_codes.purpose."""

    PASSWORD_RESET = "password_reset"
    EMAIL_VERIFICATION = "email_verification"


class OtpService:
    def __init__(self, db: AsyncSession):
        self.db = db
        self.codes = OtpRepository(db)

    async def issue(self, user_id: uuid.UUID, purpose: str) -> str:
        """Create a code and return it in plain text, for the email.

        Only its keyed hash is stored, so nobody reading the database can tell
        what the user was sent.
        """
        await self._check_send_limit(user_id, purpose)
        await self.codes.invalidate_active(user_id, purpose)

        code = generate_otp_code()
        await self.codes.create(
            user_id=user_id,
            purpose=purpose,
            code_hash=hash_otp_code(code, user_id=user_id, purpose=purpose),
            expires_at=datetime.now(timezone.utc)
            + timedelta(minutes=settings.OTP_TTL_MINUTES),
        )
        return code

    async def _check_send_limit(self, user_id: uuid.UUID, purpose: str) -> None:
        """Cap how many codes one account can be sent.

        Two things depend on this. Without it an attacker defeats the
        five-guess limit by requesting a new code after every fifth try, and
        anyone can have a victim's inbox filled by calling resend in a loop.

        Counted in the database rather than in memory, so it holds across
        restarts and across every worker process.
        """
        since = datetime.now(timezone.utc) - timedelta(minutes=settings.OTP_WINDOW_MINUTES)
        sent = await self.codes.count_since(user_id, purpose, since)
        if sent >= settings.OTP_MAX_PER_EMAIL:
            raise TooManyRequests(
                "Too many codes requested. Please try again later.",
                code="OTP_RATE_LIMITED",
            )

    async def verify(self, user_id: uuid.UUID, purpose: str, code: str) -> None:
        """Consume the code, or raise.

        Order matters: expiry and the attempt limit are checked before the code
        itself, so a dead code cannot be guessed at indefinitely.
        """
        otp = await self.codes.get_active(user_id, purpose)
        if otp is None:
            raise Unauthorized("This code is not valid.", code="OTP_INVALID")

        if otp.expires_at <= datetime.now(timezone.utc):
            raise Unauthorized("This code has expired.", code="OTP_EXPIRED")

        if otp.attempts >= settings.OTP_MAX_ATTEMPTS:
            raise TooManyRequests(
                "Too many incorrect attempts. Request a new code.",
                code="OTP_TOO_MANY_ATTEMPTS",
            )

        if not verify_otp_code(code, otp.code_hash, user_id=user_id, purpose=purpose):
            await self.codes.record_failed_attempt(otp)
            # Commit before raising: get_db rolls back on an exception, which
            # would undo the increment and make the attempt limit meaningless.
            await self.db.commit()
            raise Unauthorized("This code is not valid.", code="OTP_INVALID")

        await self.codes.consume(otp)
