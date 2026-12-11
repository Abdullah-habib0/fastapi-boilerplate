"""The users table."""

import uuid
from datetime import datetime

from sqlalchemy import Boolean, DateTime, String, func, text
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class User(Base):
    """A person who signs in to the mobile app."""

    __tablename__ = "users"

    # A random UUID, not a sequential integer: an integer id would tell anyone
    # who has one roughly how many users exist and let them guess their
    # neighbours'.
    id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, default=uuid.uuid4
    )

    full_name: Mapped[str] = mapped_column(String(120), nullable=False)

    # Always stored lowercase so "Bob@x.com" and "bob@x.com" cannot both exist.
    # The service layer lowercases before saving and before looking up; the
    # database only enforces that the stored value is unique.
    email: Mapped[str] = mapped_column(String(255), unique=True, index=True, nullable=False)

    phone: Mapped[str | None] = mapped_column(String(32), nullable=True)

    # The Argon2 hash of the password, never the password itself.
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)

    avatar_url: Mapped[str | None] = mapped_column(String(512), nullable=True)

    # When the user ticked "I agree to the Terms and Conditions", and which
    # version of the terms they saw. The version lets us ask again after the
    # terms change, instead of guessing who has seen what.
    terms_accepted_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    terms_version: Mapped[str | None] = mapped_column(String(20), nullable=True)

    # When the user entered the code emailed to them at sign-up. NULL means
    # unverified, which does not block anything today: it records who never
    # confirmed their address, so a typo is visible before they need a password
    # reset that can never arrive.
    email_verified_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    # False blocks sign-in without deleting anything (support, abuse handling).
    # server_default as well as default, so rows inserted outside the ORM
    # (a manual insert, a backfill) also get a value.
    is_active: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, server_default=text("true")
    )

    # Set by DELETE /users/me. The row stays, with the email anonymised, so the
    # address can be registered again and support can still investigate.
    # Every query that finds a user must filter on this being NULL.
    deleted_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True, index=True
    )

    # Both are set by Postgres: server_default on insert, onupdate on every
    # update. Nothing in the application assigns them.
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
    )
