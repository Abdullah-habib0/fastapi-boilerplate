"""Password hashing and tokens.

Three separate jobs, deliberately using three different tools:

  - passwords      Argon2  (slow and salted on purpose)
  - access tokens  JWT     (signed, short lived, never stored)
  - refresh tokens JWT     (long lived, and checked against the database)
"""

import hashlib
import hmac
import secrets
import uuid
from datetime import datetime, timedelta, timezone

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError

from app.core.config import settings
from app.core.errors import Unauthorized

password_hasher = PasswordHasher()


# --- Passwords ---------------------------------------------------------------

def hash_password(password: str) -> str:
    """Hash a password with Argon2, which salts it for us."""
    return password_hasher.hash(password)


def verify_password(password: str, hashed_password: str) -> bool:
    """True if the password matches the stored hash."""
    try:
        return password_hasher.verify(hashed_password, password)
    except (VerificationError, InvalidHashError):
        # Wrong password, or a stored value that is not an Argon2 hash.
        return False


# --- Tokens ------------------------------------------------------------------

def _create_token(user_id: uuid.UUID, token_type: str, lifetime: timedelta) -> str:
    now = datetime.now(timezone.utc)
    payload = {
        # "sub" has to be a string: PyJWT rejects other types when decoding.
        "sub": str(user_id),
        "type": token_type,
        "iat": now,
        "exp": now + lifetime,
        # A random id, so two tokens issued to the same user in the same second
        # are still different strings. Without it their SHA-256 hashes collide
        # on refresh_tokens.token_hash, which is UNIQUE.
        "jti": str(uuid.uuid4()),
    }
    return jwt.encode(payload, settings.JWT_SECRET, algorithm=settings.JWT_ALGORITHM)


def create_access_token(user_id: uuid.UUID) -> str:
    """A short-lived token the app sends with every request."""
    return _create_token(
        user_id,
        "access",
        timedelta(minutes=settings.ACCESS_TOKEN_TTL_MINUTES),
    )


def create_refresh_token(user_id: uuid.UUID) -> str:
    """A long-lived token used only to obtain a new access token.

    Its signature is not what makes it valid: the refresh_tokens row is. A
    token that is revoked or already rotated must be rejected even though it
    still verifies and has not expired, so always check the database.
    """
    return _create_token(
        user_id,
        "refresh",
        timedelta(days=settings.REFRESH_TOKEN_TTL_DAYS),
    )


def decode_token_payload(token: str, expected_type: str) -> dict:
    """Return the token's claims, or raise Unauthorized.

    `expected_type` matters: every token is signed with the same key, so
    without this check a 7-day refresh token would be accepted wherever a
    15-minute access token is expected.
    """
    try:
        payload = jwt.decode(
            token, settings.JWT_SECRET, algorithms=[settings.JWT_ALGORITHM]
        )
    except jwt.ExpiredSignatureError:
        # A distinct code, because the app reacts differently: expired means
        # refresh silently, invalid means send the user back to sign-in.
        raise Unauthorized("Token has expired.", code="TOKEN_EXPIRED") from None
    except jwt.InvalidTokenError:
        raise Unauthorized("Invalid token.", code="INVALID_TOKEN") from None

    if payload.get("type") != expected_type:
        raise Unauthorized("Invalid token.", code="INVALID_TOKEN")

    return payload


def decode_token(token: str, expected_type: str) -> uuid.UUID:
    """The user id from a token of the given type."""
    payload = decode_token_payload(token, expected_type)
    try:
        return uuid.UUID(payload["sub"])
    except (KeyError, ValueError):
        raise Unauthorized("Invalid token.", code="INVALID_TOKEN") from None


def password_fingerprint(password_hash: str) -> str:
    """A short digest of the stored password hash.

    Carried in the reset token and rechecked when the token is used. Because
    changing the password changes the hash, the fingerprint stops matching and
    the token becomes single-use without storing anything.
    """
    return hashlib.sha256(password_hash.encode()).hexdigest()[:16]


def create_password_reset_token(user_id: uuid.UUID, password_hash: str) -> str:
    """Proof that this user just entered the right code.

    Sent instead of the code when setting the new password, so the code can
    be consumed the moment it is verified rather than living on for a second
    request.
    """
    token = _create_token(
        user_id,
        "password_reset",
        timedelta(minutes=settings.PASSWORD_RESET_TOKEN_TTL_MINUTES),
    )
    # Re-sign with the fingerprint added.
    payload = jwt.decode(token, settings.JWT_SECRET, algorithms=[settings.JWT_ALGORITHM])
    payload["pwf"] = password_fingerprint(password_hash)
    return jwt.encode(payload, settings.JWT_SECRET, algorithm=settings.JWT_ALGORITHM)


def decode_password_reset_token(token: str) -> tuple[uuid.UUID, str]:
    """Returns (user id, password fingerprint the token was issued against)."""
    payload = decode_token_payload(token, "password_reset")
    try:
        return uuid.UUID(payload["sub"]), payload["pwf"]
    except (KeyError, ValueError):
        raise Unauthorized("Invalid token.", code="INVALID_TOKEN") from None


def decode_access_token(token: str) -> uuid.UUID:
    return decode_token(token, "access")


def decode_refresh_token(token: str) -> uuid.UUID:
    return decode_token(token, "refresh")


def hash_token(token: str) -> str:
    """The value stored in refresh_tokens.token_hash.

    Plain SHA-256, not Argon2, for two reasons: it must be deterministic so the
    token can be looked up by its hash, and it produces exactly 64 characters,
    which is what the column holds. Argon2 salts every call, so the same token
    would hash differently each time and never match.

    Fast hashing is safe here because a refresh token is 256 random bits, with
    nothing to guess. Passwords are the opposite, which is why they use Argon2.
    """
    return hashlib.sha256(token.encode()).hexdigest()


# --- One-time codes ----------------------------------------------------------

def generate_otp_code() -> str:
    """A random numeric code, zero-padded to OTP_LENGTH.

    secrets, not random: random is a predictable generator, and a handful of
    observed codes would be enough to work out the ones that follow.
    """
    upper_bound = 10 ** settings.OTP_LENGTH
    return f"{secrets.randbelow(upper_bound):0{settings.OTP_LENGTH}d}"


def hash_otp_code(code: str, *, user_id: uuid.UUID, purpose: str) -> str:
    """Keyed hash of a code, for otp_codes.code_hash.

    HMAC rather than a plain digest: a four-digit code has only 10,000
    possible values, so anyone who read the table could hash all of them and
    match. Keying it with JWT_SECRET makes a stolen database useless on its own.

    The user id and purpose are part of the message, so the same digits for two
    people produce different hashes, and a verification code cannot be replayed
    as a password reset code.
    """
    message = f"{user_id}:{purpose}:{code}".encode()
    return hmac.new(settings.JWT_SECRET.encode(), message, hashlib.sha256).hexdigest()


def verify_otp_code(code: str, code_hash: str, *, user_id: uuid.UUID, purpose: str) -> bool:
    """compare_digest, not ==: a plain comparison stops at the first differing
    byte, and the time it takes leaks how much of the code was right."""
    expected = hash_otp_code(code, user_id=user_id, purpose=purpose)
    return hmac.compare_digest(expected, code_hash)
