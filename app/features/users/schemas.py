"""What a user looks like in an API response."""

from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, ConfigDict, EmailStr, Field


class UserResponse(BaseModel):
    """The user object returned by register, login and /users/me.

    Fields are listed explicitly rather than copied from the model, so a column
    added to the users table can never leak into a response by accident. Note
    what is absent: password_hash, is_active and deleted_at are internal.
    """

    id: UUID
    full_name: str
    email: EmailStr
    phone: str | None
    avatar_url: str | None

    # Null until the user enters the code emailed at sign-up. Lets a client
    # show a "confirm your email" prompt without a second request.
    email_verified_at: datetime | None
    terms_accepted_at: datetime | None
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)
    # Lets FastAPI build this straight from a User row (reads attributes
    # instead of expecting a dict).

class UpdateProfileRequest(BaseModel):
    """Update a profile.

    Every field is optional: only the ones sent are changed. Email is not here
    on purpose — changing it needs the new address verified first, which is its
    own flow.
    """

    full_name: str | None = Field(default=None, min_length=1, max_length=120)
    phone: str | None = Field(default=None, max_length=32)


class ChangePasswordRequest(BaseModel):
    current_password: str
    new_password: str = Field(min_length=8, max_length=128)


class DeleteAccountRequest(BaseModel):
    """Deleting asks for the password again: an unlocked phone left on a desk
    should not be enough to destroy someone's account."""

    password: str
