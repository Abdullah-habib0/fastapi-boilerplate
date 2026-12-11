"""Sign-up, sign-in and token handling.

The endpoints in routes.py do nothing but call these methods. Everything that
counts as a decision lives here.
"""

import uuid
from datetime import datetime, timedelta, timezone
from hmac import compare_digest

from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.errors import Conflict, Forbidden, Unauthorized
from app.core.security import (
    create_access_token,
    create_password_reset_token,
    create_refresh_token,
    decode_password_reset_token,
    decode_refresh_token,
    hash_password,
    password_fingerprint,
    hash_token,
    verify_password,
)
from app.features.auth import emails
from app.features.auth.otp import OtpPurpose, OtpService
from app.features.auth.repository import RefreshTokenRepository
from app.integrations.email import email_sender
from app.features.auth.schemas import LoginRequest, RegisterRequest, TokenResponse
from app.features.users.models import User
from app.features.users.repository import UserRepository
from app.features.users.schemas import UserResponse

# Verified against when the email is unknown, so a request for a non-existent
# account takes as long as one for a real account. Without this, response times
# reveal which addresses are registered.
DUMMY_PASSWORD_HASH = hash_password("not-a-real-password")


class AuthService:
    def __init__(self, db: AsyncSession):
        self.db = db
        self.users = UserRepository(db)
        self.tokens = RefreshTokenRepository(db)
        self.otp = OtpService(db)

    async def register(
        self,
        data: RegisterRequest,
        *,
        device_id: str | None = None,
        user_agent: str | None = None,
    ) -> TokenResponse:
        if not data.accept_terms:
            raise Forbidden(
                "You must accept the terms and conditions to create an account.",
                code="TERMS_NOT_ACCEPTED",
            )

        if await self.users.get_by_email(data.email):
            raise Conflict(
                "An account with this email already exists.",
                code="EMAIL_ALREADY_REGISTERED",
            )

        try:
            user = await self.users.create(
                full_name=data.full_name,
                email=data.email,
                phone=data.phone,
                password_hash=hash_password(data.password),
                terms_accepted_at=datetime.now(timezone.utc),
                terms_version=settings.TERMS_VERSION,
            )
        except IntegrityError:
            # Two registrations for the same email at once: both passed the
            # check above, and the unique index caught the loser.
            await self.db.rollback()
            raise Conflict(
                "An account with this email already exists.",
                code="EMAIL_ALREADY_REGISTERED",
            ) from None

        # Non-blocking: the account works straight away. This only records
        # whether the address was real, so a typo is visible before the user
        # needs a password reset that could never arrive.
        await self._send_verification_code(user)

        return await self._issue_tokens(user, device_id=device_id, user_agent=user_agent)

    async def login(
        self,
        data: LoginRequest,
        *,
        device_id: str | None = None,
        user_agent: str | None = None,
    ) -> TokenResponse:
        user = await self.users.get_by_email(data.email)

        # The same error either way. Saying "no such account" would turn this
        # endpoint into a way to discover who has one.
        if user is None:
            verify_password(data.password, DUMMY_PASSWORD_HASH)
            raise Unauthorized(
                "Email or password is incorrect.", code="INVALID_CREDENTIALS"
            )

        if not verify_password(data.password, user.password_hash):
            raise Unauthorized(
                "Email or password is incorrect.", code="INVALID_CREDENTIALS"
            )

        if not user.is_active:
            raise Forbidden(
                "This account has been disabled.", code="ACCOUNT_DISABLED"
            )

        return await self._issue_tokens(user, device_id=device_id, user_agent=user_agent)

    async def refresh(self, refresh_token: str) -> TokenResponse:
        """Exchange a refresh token for a new pair, retiring the old one."""
        # Checks the signature, expiry and that this is a refresh token.
        decode_refresh_token(refresh_token)

        stored = await self.tokens.get_by_token_hash(hash_token(refresh_token))
        if stored is None:
            raise Unauthorized("Invalid token.", code="INVALID_TOKEN")

        if stored.revoked_at is not None:
            # This token was already used or logged out, yet someone still has
            # it. Treat it as stolen and sign every device out; the real user
            # signs in again, the thief's copy is worthless.
            await self.tokens.revoke_all_for_user(stored.user_id)
            # Commit before raising. get_db rolls back on any exception, which
            # would otherwise undo the revocation we just made.
            await self.db.commit()
            raise Unauthorized(
                "This session is no longer valid. Please sign in again.",
                code="TOKEN_REVOKED",
            )

        if stored.expires_at <= datetime.now(timezone.utc):
            raise Unauthorized("Token has expired.", code="TOKEN_EXPIRED")

        user = await self.users.get_by_id(stored.user_id)
        if user is None or not user.is_active:
            raise Unauthorized("Invalid token.", code="INVALID_TOKEN")

        await self.tokens.revoke(stored)
        return await self._issue_tokens(
            user, device_id=stored.device_id, user_agent=stored.user_agent
        )

    async def logout(self, refresh_token: str) -> None:
        """Retire one device's token.

        Never fails. An unknown or already-revoked token means the caller is
        logged out either way, and reporting otherwise would leak which tokens
        exist. The access token cannot be revoked; it expires on its own within
        ACCESS_TOKEN_TTL_MINUTES.
        """
        stored = await self.tokens.get_by_token_hash(hash_token(refresh_token))
        if stored is not None and stored.revoked_at is None:
            await self.tokens.revoke(stored)

    async def _issue_tokens(
        self,
        user: User,
        *,
        device_id: str | None,
        user_agent: str | None,
    ) -> TokenResponse:
        access_token = create_access_token(user.id)
        refresh_token = create_refresh_token(user.id)

        await self.tokens.create(
            user_id=user.id,
            # Only the hash is stored; the raw token goes to the client.
            token_hash=hash_token(refresh_token),
            expires_at=datetime.now(timezone.utc)
            + timedelta(days=settings.REFRESH_TOKEN_TTL_DAYS),
            device_id=device_id,
            user_agent=user_agent,
        )

        return TokenResponse(
            access_token=access_token,
            refresh_token=refresh_token,
            expires_in=settings.ACCESS_TOKEN_TTL_MINUTES * 60,
            user=UserResponse.model_validate(user),
        )

    # --- Password reset ------------------------------------------------------

    async def forgot_password(self, email: str) -> None:
        """Email a reset code, if the address belongs to an account.

        Returns nothing either way. Telling the caller whether an account
        exists would turn this endpoint into a way to enumerate users, so an
        unknown address is silently ignored and the app shows the same screen.
        """
        user = await self.users.get_by_email(email)
        if user is None:
            return

        code = await self.otp.issue(user.id, OtpPurpose.PASSWORD_RESET)
        subject, body = emails.password_reset_email(code)
        await email_sender.send(to=user.email, subject=subject, body=body)

    async def verify_password_reset_code(self, email: str, code: str) -> str:
        """Check the code and hand back a token for the Reset Password screen."""
        user = await self.users.get_by_email(email)
        if user is None:
            # Same error as a wrong code: an unknown address must not be
            # distinguishable from a bad code.
            raise Unauthorized("This code is not valid.", code="OTP_INVALID")

        await self.otp.verify(user.id, OtpPurpose.PASSWORD_RESET, code)
        return create_password_reset_token(user.id, user.password_hash)

    async def reset_password(self, reset_token: str, new_password: str) -> None:
        """Set the new password and sign every device out.

        Revoking all refresh tokens is the point of a reset: if the account was
        taken over, the attacker's session has to die with the old password.
        """
        user_id, fingerprint = decode_password_reset_token(reset_token)

        user = await self.users.get_by_id(user_id)
        if user is None:
            raise Unauthorized("Invalid token.", code="INVALID_TOKEN")

        # The token was issued against the old password. Once the password has
        # changed the fingerprint no longer matches, so each token works once.
        if not compare_digest(fingerprint, password_fingerprint(user.password_hash)):
            raise Unauthorized("This link has already been used.", code="TOKEN_ALREADY_USED")

        user.password_hash = hash_password(new_password)
        await self.tokens.revoke_all_for_user(user.id)

    # --- Email verification --------------------------------------------------

    async def _send_verification_code(self, user: User) -> None:
        code = await self.otp.issue(user.id, OtpPurpose.EMAIL_VERIFICATION)
        subject, body = emails.email_verification_email(code)
        await email_sender.send(to=user.email, subject=subject, body=body)

    async def verify_email(self, email: str, code: str) -> None:
        user = await self.users.get_by_email(email)
        if user is None:
            raise Unauthorized("This code is not valid.", code="OTP_INVALID")

        if user.email_verified_at is not None:
            # Already done. Succeed quietly rather than making the app handle
            # an error for something that is not a problem.
            return

        await self.otp.verify(user.id, OtpPurpose.EMAIL_VERIFICATION, code)
        await self.users.mark_email_verified(user)

    async def resend_verification_code(self, email: str) -> None:
        """Silent for unknown or already-verified addresses, like forgot_password."""
        user = await self.users.get_by_email(email)
        if user is None or user.email_verified_at is not None:
            return

        await self._send_verification_code(user)
