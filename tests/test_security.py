"""Unit tests for hashing and tokens. No database involved."""

import uuid
from datetime import timedelta

import pytest

from app.core.config import settings
from app.core.errors import Unauthorized
from app.core.security import (
    create_access_token,
    create_refresh_token,
    decode_access_token,
    decode_refresh_token,
    generate_otp_code,
    hash_otp_code,
    hash_password,
    hash_token,
    verify_otp_code,
    verify_password,
    _create_token,
)


def test_password_round_trip():
    hashed = hash_password("correct horse battery")
    assert verify_password("correct horse battery", hashed)
    assert not verify_password("wrong password", hashed)


def test_password_hash_is_salted():
    """Two users with the same password must not share a hash."""
    assert hash_password("same") != hash_password("same")


def test_verify_password_survives_a_corrupt_hash():
    assert verify_password("anything", "not-an-argon2-hash") is False


def test_hash_token_is_deterministic_and_fits_the_column():
    """Refresh lookups are by hash, so it must be reproducible and 64 chars."""
    assert hash_token("abc") == hash_token("abc")
    assert len(hash_token("abc")) == 64


def test_access_token_round_trip():
    user_id = uuid.uuid4()
    assert decode_access_token(create_access_token(user_id)) == user_id


def test_refresh_tokens_are_unique_per_call():
    """Two logins in the same second must not collide on token_hash."""
    user_id = uuid.uuid4()
    assert create_refresh_token(user_id) != create_refresh_token(user_id)


def test_a_refresh_token_is_not_an_access_token():
    """Both are signed with the same key; only the type claim separates them."""
    token = create_refresh_token(uuid.uuid4())
    with pytest.raises(Unauthorized) as exc:
        decode_access_token(token)
    assert exc.value.code == "INVALID_TOKEN"


def test_expired_token_is_reported_as_expired():
    """The app refreshes on TOKEN_EXPIRED and signs out on INVALID_TOKEN."""
    token = _create_token(uuid.uuid4(), "access", timedelta(seconds=-1))
    with pytest.raises(Unauthorized) as exc:
        decode_access_token(token)
    assert exc.value.code == "TOKEN_EXPIRED"


def test_tampered_token_is_rejected():
    token = create_access_token(uuid.uuid4())
    with pytest.raises(Unauthorized):
        decode_access_token(token[:-3] + "aaa")


def test_otp_codes_have_the_configured_length_including_leading_zeros():
    codes = [generate_otp_code() for _ in range(200)]
    assert all(
        len(code) == settings.OTP_LENGTH and code.isdigit() for code in codes
    )
    assert len(set(codes)) > 1, "codes must not be constant"


def test_otp_hash_is_bound_to_user_and_purpose():
    """A verification code must not work as a password reset code."""
    user_id, other_user = uuid.uuid4(), uuid.uuid4()
    code = "4" * settings.OTP_LENGTH
    wrong = "5" * settings.OTP_LENGTH
    hashed = hash_otp_code(code, user_id=user_id, purpose="password_reset")

    assert verify_otp_code(code, hashed, user_id=user_id, purpose="password_reset")
    assert not verify_otp_code(wrong, hashed, user_id=user_id, purpose="password_reset")
    assert not verify_otp_code(code, hashed, user_id=other_user, purpose="password_reset")
    assert not verify_otp_code(code, hashed, user_id=user_id, purpose="email_verification")
