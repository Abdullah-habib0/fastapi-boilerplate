"""Auth endpoints.

Thin on purpose: read the request, hand it to AuthService, return the result.
All the logic is in service.py.
"""

from fastapi import APIRouter, Depends, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.rate_limit import limit_by_ip
from app.db.session import get_db
from app.features.auth.schemas import (
    ForgotPasswordRequest,
    LoginRequest,
    LogoutRequest,
    RefreshRequest,
    RegisterRequest,
    ResendVerificationRequest,
    ResetPasswordRequest,
    TokenResponse,
    VerifyEmailRequest,
    VerifyOtpRequest,
    VerifyOtpResponse,
)
from app.features.auth.service import AuthService

router = APIRouter(prefix="/auth", tags=["auth"])

# One bucket for everything that sends or checks a code, so an attacker cannot
# get a fresh allowance by switching between reset and verification endpoints.
otp_ip_limit = Depends(
    limit_by_ip(
        "otp",
        limit=settings.RATE_LIMIT_OTP_PER_IP,
        window_seconds=settings.RATE_LIMIT_OTP_WINDOW_SECONDS,
    )
)

login_ip_limit = Depends(
    limit_by_ip(
        "login",
        limit=settings.RATE_LIMIT_LOGIN_PER_IP,
        window_seconds=settings.RATE_LIMIT_LOGIN_WINDOW_SECONDS,
    )
)


def client_info(request: Request) -> dict:
    """Which device this token belongs to, for the signed-in devices list."""
    return {
        "device_id": request.headers.get("X-Device-Id"),
        "user_agent": request.headers.get("User-Agent"),
    }


@router.post(
    "/register",
    response_model=TokenResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create an account",
)
async def register(
    data: RegisterRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    return await AuthService(db).register(data, **client_info(request))


@router.post(
    "/login",
    response_model=TokenResponse,
    summary="Sign in",
    dependencies=[login_ip_limit],
)
async def login(
    data: LoginRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    return await AuthService(db).login(data, **client_info(request))


@router.post(
    "/refresh",
    response_model=TokenResponse,
    summary="Exchange a refresh token for a new pair",
)
async def refresh(data: RefreshRequest, db: AsyncSession = Depends(get_db)):
    return await AuthService(db).refresh(data.refresh_token)


@router.post(
    "/logout",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Sign out of this device",
)
async def logout(data: LogoutRequest, db: AsyncSession = Depends(get_db)):
    await AuthService(db).logout(data.refresh_token)


# --- Password reset ----------------------------------------------------------


@router.post(
    "/forgot-password",
    dependencies=[otp_ip_limit],
    status_code=status.HTTP_202_ACCEPTED,
    summary="Email a password reset code",
)
async def forgot_password(
    data: ForgotPasswordRequest, db: AsyncSession = Depends(get_db)
):
    """Always 202, even for an address with no account.

    Anything else would let anyone check which emails are registered.
    """
    await AuthService(db).forgot_password(data.email)


@router.post(
    "/otp/resend",
    dependencies=[otp_ip_limit],
    status_code=status.HTTP_202_ACCEPTED,
    summary="Send a fresh password reset code",
)
async def resend_otp(data: ForgotPasswordRequest, db: AsyncSession = Depends(get_db)):
    """Issuing a new code invalidates the previous one."""
    await AuthService(db).forgot_password(data.email)


@router.post(
    "/otp/verify",
    dependencies=[otp_ip_limit],
    response_model=VerifyOtpResponse,
    summary="Check a password reset code",
)
async def verify_otp(data: VerifyOtpRequest, db: AsyncSession = Depends(get_db)):
    reset_token = await AuthService(db).verify_password_reset_code(data.email, data.code)
    return VerifyOtpResponse(reset_token=reset_token)


@router.post(
    "/reset-password",
    dependencies=[otp_ip_limit],
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Set a new password",
)
async def reset_password(
    data: ResetPasswordRequest, db: AsyncSession = Depends(get_db)
):
    await AuthService(db).reset_password(data.reset_token, data.new_password)


# --- Email verification ------------------------------------------------------


@router.post(
    "/verify-email",
    dependencies=[otp_ip_limit],
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Confirm an email address with the code sent at sign-up",
)
async def verify_email(data: VerifyEmailRequest, db: AsyncSession = Depends(get_db)):
    await AuthService(db).verify_email(data.email, data.code)


@router.post(
    "/verify-email/resend",
    dependencies=[otp_ip_limit],
    status_code=status.HTTP_202_ACCEPTED,
    summary="Send a fresh email verification code",
)
async def resend_verification(
    data: ResendVerificationRequest, db: AsyncSession = Depends(get_db)
):
    await AuthService(db).resend_verification_code(data.email)
