"""Database queries for users.

Built with the request's session and used for the life of that request:

    users = UserRepository(db)
    user = await users.get_by_email(email)

Every lookup filters out soft-deleted rows here, so no caller has to remember to.
"""

import uuid
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.features.users.models import User


def normalize_email(email: str) -> str:
    """Emails are stored and compared lowercase.

    Phone keyboards capitalise the first letter, so "Bob@x.com" typed on a
    phone must find the account registered as "bob@x.com".
    """
    return email.strip().lower()


class UserRepository:
    def __init__(self, db: AsyncSession):
        self.db = db

    async def get_by_email(self, email: str) -> User | None:
        result = await self.db.execute(
            select(User).where(
                User.email == normalize_email(email),
                User.deleted_at.is_(None),
            )
        )
        return result.scalar_one_or_none()

    async def get_by_id(self, user_id: uuid.UUID) -> User | None:
        result = await self.db.execute(
            select(User).where(User.id == user_id, User.deleted_at.is_(None))
        )
        return result.scalar_one_or_none()

    async def create(
        self,
        *,
        full_name: str,
        email: str,
        phone: str | None,
        password_hash: str,
        terms_accepted_at: datetime | None = None,
        terms_version: str | None = None,
    ) -> User:
        """Add a user and flush, so the generated id is available to the caller.

        Flush sends the INSERT but does not commit; get_db commits when the
        request finishes successfully.
        """
        user = User(
            full_name=full_name,
            email=normalize_email(email),
            phone=phone,
            password_hash=password_hash,
            terms_accepted_at=terms_accepted_at,
            terms_version=terms_version,
        )
        self.db.add(user)
        await self.db.flush()
        return user

    async def mark_email_verified(self, user: User) -> None:
        user.email_verified_at = datetime.now(timezone.utc)
        await self.db.flush()

    async def soft_delete(self, user: User) -> None:
        """Retire the account without destroying the row.

        The email is replaced so the address can be registered again and so the
        unique index still holds. Everything else stays, because the user's
        analyses and signed documents reference this row; a purge job removes
        it for real once the retention period is over.
        """
        user.deleted_at = datetime.now(timezone.utc)
        user.email = f"deleted+{user.id}@deleted.invalid"
        user.is_active = False
        await self.db.flush()
