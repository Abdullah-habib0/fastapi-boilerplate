"""Profile, password and account actions for the signed-in user."""

from datetime import datetime, timezone

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.errors import Unauthorized
from app.core.security import hash_password, verify_password
from app.features.auth.repository import RefreshTokenRepository
from app.features.users.models import User
from app.features.users.repository import UserRepository
from app.features.users.schemas import UpdateProfileRequest


class UserService:
    def __init__(self, db: AsyncSession):
        self.db = db
        self.users = UserRepository(db)
        self.tokens = RefreshTokenRepository(db)

    async def update_profile(self, user: User, data: UpdateProfileRequest) -> User:
        """Apply only the fields the client actually sent.

        exclude_unset matters: a field left out means "leave it alone", while a
        field sent as null means "clear it". Without it, omitting phone would
        wipe it.
        """
        for field, value in data.model_dump(exclude_unset=True).items():
            setattr(user, field, value)
        await self.db.flush()
        return user

    async def change_password(
        self, user: User, current_password: str, new_password: str
    ) -> None:
        """Requires the current password, then signs every device out.

        Asking for the current password stops someone with a borrowed unlocked
        phone from taking the account over. Revoking the tokens is what makes a
        password change useful after a suspected compromise.
        """
        if not verify_password(current_password, user.password_hash):
            raise Unauthorized(
                "Your current password is incorrect.", code="INVALID_CREDENTIALS"
            )

        user.password_hash = hash_password(new_password)
        await self.tokens.revoke_all_for_user(user.id)

    async def accept_terms(self, user: User) -> User:
        """Records agreement to the terms currently shown in the app."""
        user.terms_accepted_at = datetime.now(timezone.utc)
        user.terms_version = settings.TERMS_VERSION
        await self.db.flush()
        return user

    async def delete_account(self, user: User, password: str) -> None:
        if not verify_password(password, user.password_hash):
            raise Unauthorized(
                "Your password is incorrect.", code="INVALID_CREDENTIALS"
            )

        await self.tokens.revoke_all_for_user(user.id)
        await self.users.soft_delete(user)
