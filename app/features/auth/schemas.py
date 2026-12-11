"""What the auth endpoints accept and return."""

from pydantic import BaseModel, EmailStr, Field

from app.core.config import settings

from app.features.users.schemas import UserResponse


class RegisterRequest(BaseModel):
    """Sign up."""

    full_name: str = Field(min_length=1, max_length=120)
    email: EmailStr
    phone: str | None = Field(default=None, max_length=32)
    password: str = Field(min_length=8, max_length=128)

    # Enforced here rather than trusting a client to have shown the terms.
    accept_terms: bool


class LoginRequest(BaseModel):
    """Sign in."""

    email: EmailStr
    password: str


class RefreshRequest(BaseModel):
    refresh_token: str


class LogoutRequest(BaseModel):
    refresh_token: str


class TokenResponse(BaseModel):
    """Returned by register, login and refresh."""

    access_token: str
    refresh_token: str
    token_type: str = "bearer"

    # Seconds until access_token expires, so the app can refresh ahead of time
    # instead of waiting for a request to fail with 401.
    expires_in: int

    # Included so a client can show the user's name straight after sign-in,
    # without a second request.
    user: UserResponse


class ForgotPasswordRequest(BaseModel):
    """Start a password reset, and resend a code."""

    email: EmailStr


class VerifyOtpRequest(BaseModel):
    """Submit the code that was emailed."""

    email: EmailStr
    code: str = Field(
        min_length=settings.OTP_LENGTH,
        max_length=settings.OTP_LENGTH,
        pattern=r"^\d+$",
    )


class VerifyOtpResponse(BaseModel):
    """Proof the code was right, sent back when setting the new password."""

    reset_token: str


class ResetPasswordRequest(BaseModel):
    """Set a new password."""

    reset_token: str
    new_password: str = Field(min_length=8, max_length=128)


class VerifyEmailRequest(BaseModel):
    """Confirm an email address."""

    email: EmailStr
    code: str = Field(
        min_length=settings.OTP_LENGTH,
        max_length=settings.OTP_LENGTH,
        pattern=r"^\d+$",
    )


class ResendVerificationRequest(BaseModel):
    email: EmailStr
