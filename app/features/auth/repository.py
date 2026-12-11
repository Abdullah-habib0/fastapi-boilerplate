"""Database queries for refresh tokens.

    tokens = RefreshTokenRepository(db)
    row = await tokens.get_by_token_hash(hash_token(incoming))

Only hashes are ever passed in or stored; the raw token exists on the client.
"""

import uuid
from datetime import datetime, timezone

from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.features.auth.models import OtpCode, RefreshToken


class RefreshTokenRepository:
    def __init__(self, db: AsyncSession):
        self.db = db

    async def create(
        self,
        *,
        user_id: uuid.UUID,
        token_hash: str,
        expires_at: datetime,
        device_id: str | None = None,
        user_agent: str | None = None,
    ) -> RefreshToken:
        token = RefreshToken(
            user_id=user_id,
            token_hash=token_hash,
            expires_at=expires_at,
            device_id=device_id,
            user_agent=user_agent,
        )
        self.db.add(token)
        await self.db.flush()
        return token

    async def get_by_token_hash(self, token_hash: str) -> RefreshToken | None:
        """Find a token row. May be revoked or expired: the caller decides."""
        result = await self.db.execute(
            select(RefreshToken).where(RefreshToken.token_hash == token_hash)
        )
        return result.scalar_one_or_none()

    async def revoke(self, token: RefreshToken) -> None:
        """Retire one token, on logout or when it is rotated by a refresh."""
        token.revoked_at = datetime.now(timezone.utc)
        await self.db.flush()

    async def revoke_all_for_user(self, user_id: uuid.UUID) -> None:
        """Sign the user out of every device.

        Used by change-password and delete-account in step 5: after either, a
        token issued before the change must stop working.
        """
        await self.db.execute(
            update(RefreshToken)
            .where(RefreshToken.user_id == user_id, RefreshToken.revoked_at.is_(None))
            .values(revoked_at=datetime.now(timezone.utc))
        )
        await self.db.flush()


class OtpRepository:
    def __init__(self, db: AsyncSession):
        self.db = db

    async def invalidate_active(self, user_id: uuid.UUID, purpose: str) -> None:
        """Retire any live code before issuing a new one.

        Without this, tapping "resend" three times leaves three working codes,
        which triples an attacker's chances.
        """
        await self.db.execute(
            update(OtpCode)
            .where(
                OtpCode.user_id == user_id,
                OtpCode.purpose == purpose,
                OtpCode.consumed_at.is_(None),
            )
            .values(consumed_at=datetime.now(timezone.utc))
        )
        await self.db.flush()

    async def create(
        self,
        *,
        user_id: uuid.UUID,
        purpose: str,
        code_hash: str,
        expires_at: datetime,
    ) -> OtpCode:
        otp = OtpCode(
            user_id=user_id,
            purpose=purpose,
            code_hash=code_hash,
            expires_at=expires_at,
        )
        self.db.add(otp)
        await self.db.flush()
        return otp

    async def get_active(self, user_id: uuid.UUID, purpose: str) -> OtpCode | None:
        """The newest unconsumed code. May be expired: the caller decides."""
        result = await self.db.execute(
            select(OtpCode)
            .where(
                OtpCode.user_id == user_id,
                OtpCode.purpose == purpose,
                OtpCode.consumed_at.is_(None),
            )
            .order_by(OtpCode.created_at.desc())
            .limit(1)
        )
        return result.scalar_one_or_none()

    async def consume(self, otp: OtpCode) -> None:
        """Mark a code used, so it works exactly once."""
        otp.consumed_at = datetime.now(timezone.utc)
        await self.db.flush()

    async def record_failed_attempt(self, otp: OtpCode) -> None:
        otp.attempts += 1
        await self.db.flush()

    async def count_since(self, user_id: uuid.UUID, purpose: str, since: datetime) -> int:
        """How many codes this user was sent recently. Used for rate limiting."""
        result = await self.db.execute(
            select(func.count())
            .select_from(OtpCode)
            .where(
                OtpCode.user_id == user_id,
                OtpCode.purpose == purpose,
                OtpCode.created_at >= since,
            )
        )
        return result.scalar_one()
