"""Forgot password, code entry, and setting a new one."""

from app.core.config import settings
from tests.conftest import code_from

REGISTER = {
    "full_name": "Reset User",
    "email": "reset@example.com",
    "password": "oldpassword1",
    "accept_terms": True,
}


async def setup_user(client, api, sent_emails):
    response = await client.post(f"{api}/auth/register", json=REGISTER)
    sent_emails.clear()  # drop the sign-up verification email
    return response.json()


async def request_code(client, api, sent_emails, email=REGISTER["email"]):
    await client.post(f"{api}/auth/forgot-password", json={"email": email})
    return code_from(sent_emails)


async def test_forgot_password_looks_the_same_for_an_unknown_address(
    client, api, sent_emails
):
    """Otherwise this endpoint reports who has an account."""
    await setup_user(client, api, sent_emails)

    known = await client.post(f"{api}/auth/forgot-password", json={"email": REGISTER["email"]})
    unknown = await client.post(f"{api}/auth/forgot-password", json={"email": "nobody@example.com"})

    assert known.status_code == unknown.status_code == 202
    assert known.text == unknown.text
    assert len(sent_emails) == 1, "no email may be sent to an unknown address"


async def test_the_whole_reset_flow(client, api, sent_emails):
    await setup_user(client, api, sent_emails)
    code = await request_code(client, api, sent_emails)

    verify = await client.post(
        f"{api}/auth/otp/verify", json={"email": REGISTER["email"], "code": code}
    )
    assert verify.status_code == 200
    reset_token = verify.json()["reset_token"]

    reset = await client.post(
        f"{api}/auth/reset-password",
        json={"reset_token": reset_token, "new_password": "brandnewpass9"},
    )
    assert reset.status_code == 204

    old = await client.post(
        f"{api}/auth/login", json={"email": REGISTER["email"], "password": "oldpassword1"}
    )
    new = await client.post(
        f"{api}/auth/login", json={"email": REGISTER["email"], "password": "brandnewpass9"}
    )
    assert old.status_code == 401
    assert new.status_code == 200


async def test_resetting_signs_every_device_out(client, api, sent_emails):
    """The point of a reset after a compromise: the attacker's session dies."""
    tokens = await setup_user(client, api, sent_emails)
    code = await request_code(client, api, sent_emails)

    reset_token = (
        await client.post(
            f"{api}/auth/otp/verify", json={"email": REGISTER["email"], "code": code}
        )
    ).json()["reset_token"]
    await client.post(
        f"{api}/auth/reset-password",
        json={"reset_token": reset_token, "new_password": "brandnewpass9"},
    )

    refresh = await client.post(
        f"{api}/auth/refresh", json={"refresh_token": tokens["refresh_token"]}
    )
    assert refresh.status_code == 401


async def test_a_code_works_only_once(client, api, sent_emails):
    await setup_user(client, api, sent_emails)
    code = await request_code(client, api, sent_emails)
    payload = {"email": REGISTER["email"], "code": code}

    assert (await client.post(f"{api}/auth/otp/verify", json=payload)).status_code == 200
    second = await client.post(f"{api}/auth/otp/verify", json=payload)
    assert second.status_code == 401
    assert second.json()["error"]["code"] == "OTP_INVALID"


async def test_a_reset_token_works_only_once(client, api, sent_emails):
    """Intercepting the token must not allow a second password change."""
    await setup_user(client, api, sent_emails)
    code = await request_code(client, api, sent_emails)
    reset_token = (
        await client.post(
            f"{api}/auth/otp/verify", json={"email": REGISTER["email"], "code": code}
        )
    ).json()["reset_token"]

    first = await client.post(
        f"{api}/auth/reset-password",
        json={"reset_token": reset_token, "new_password": "brandnewpass9"},
    )
    second = await client.post(
        f"{api}/auth/reset-password",
        json={"reset_token": reset_token, "new_password": "attackerpass9"},
    )

    assert first.status_code == 204
    assert second.status_code == 401
    assert second.json()["error"]["code"] == "TOKEN_ALREADY_USED"

    login = await client.post(
        f"{api}/auth/login", json={"email": REGISTER["email"], "password": "attackerpass9"}
    )
    assert login.status_code == 401


async def test_five_wrong_guesses_kill_the_code(client, api, sent_emails):
    """The whole safety of a four-digit code rests on this."""
    await setup_user(client, api, sent_emails)
    code = await request_code(client, api, sent_emails)
    zeros = "0" * settings.OTP_LENGTH
    wrong = zeros if code != zeros else "1" * settings.OTP_LENGTH

    for _ in range(5):
        response = await client.post(
            f"{api}/auth/otp/verify", json={"email": REGISTER["email"], "code": wrong}
        )
        assert response.json()["error"]["code"] == "OTP_INVALID"

    blocked = await client.post(
        f"{api}/auth/otp/verify", json={"email": REGISTER["email"], "code": wrong}
    )
    assert blocked.json()["error"]["code"] == "OTP_TOO_MANY_ATTEMPTS"

    # Even the right code is refused once the limit is reached.
    correct = await client.post(
        f"{api}/auth/otp/verify", json={"email": REGISTER["email"], "code": code}
    )
    assert correct.json()["error"]["code"] == "OTP_TOO_MANY_ATTEMPTS"


async def test_a_new_code_invalidates_the_previous_one(client, api, sent_emails):
    """Otherwise pressing resend three times leaves three working codes."""
    await setup_user(client, api, sent_emails)
    first = await request_code(client, api, sent_emails)
    second = await request_code(client, api, sent_emails)
    assert first != second

    old = await client.post(
        f"{api}/auth/otp/verify", json={"email": REGISTER["email"], "code": first}
    )
    new = await client.post(
        f"{api}/auth/otp/verify", json={"email": REGISTER["email"], "code": second}
    )
    assert old.status_code == 401
    assert new.status_code == 200


async def test_only_three_codes_per_email(client, api, sent_emails):
    """Without this, an attacker just requests a new code every five guesses."""
    await setup_user(client, api, sent_emails)

    statuses = []
    for _ in range(5):
        response = await client.post(
            f"{api}/auth/forgot-password", json={"email": REGISTER["email"]}
        )
        statuses.append(response.status_code)

    assert statuses == [202, 202, 202, 429, 429]
    assert len(sent_emails) == 3, "no email may be sent once the limit is reached"
