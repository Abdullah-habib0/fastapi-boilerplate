"""Confirming an email address, which must never block using the app."""

from app.core.config import settings
from tests.conftest import code_from

REGISTER = {
    "full_name": "Verify User",
    "email": "verify@example.com",
    "password": "supersecret1",
    "accept_terms": True,
}


async def test_registering_sends_a_code_but_grants_access_anyway(
    client, api, sent_emails
):
    """Non-blocking by design: email trouble must not lock people out."""
    response = await client.post(f"{api}/auth/register", json=REGISTER)

    assert response.status_code == 201
    assert response.json()["access_token"]
    assert response.json()["user"]["email_verified_at"] is None
    assert len(sent_emails) == 1

    login = await client.post(
        f"{api}/auth/login",
        json={"email": REGISTER["email"], "password": REGISTER["password"]},
    )
    assert login.status_code == 200


async def test_verifying_marks_the_address_and_is_repeatable(client, api, sent_emails):
    tokens = (await client.post(f"{api}/auth/register", json=REGISTER)).json()
    code = code_from(sent_emails)

    wrong = await client.post(
        f"{api}/auth/verify-email", json={"email": REGISTER["email"], "code": "0" * settings.OTP_LENGTH}
    )
    assert wrong.status_code == 401

    ok = await client.post(
        f"{api}/auth/verify-email", json={"email": REGISTER["email"], "code": code}
    )
    assert ok.status_code == 204

    # Tapping the button twice is not an error.
    again = await client.post(
        f"{api}/auth/verify-email", json={"email": REGISTER["email"], "code": code}
    )
    assert again.status_code == 204

    me = await client.get(
        f"{api}/users/me",
        headers={"Authorization": f"Bearer {tokens['access_token']}"},
    )
    assert me.json()["email_verified_at"] is not None


async def test_resend_says_nothing_about_who_exists(client, api, sent_emails):
    await client.post(f"{api}/auth/register", json=REGISTER)
    code = code_from(sent_emails)
    await client.post(
        f"{api}/auth/verify-email", json={"email": REGISTER["email"], "code": code}
    )
    sent_emails.clear()

    verified = await client.post(
        f"{api}/auth/verify-email/resend", json={"email": REGISTER["email"]}
    )
    unknown = await client.post(
        f"{api}/auth/verify-email/resend", json={"email": "nobody@example.com"}
    )

    assert verified.status_code == unknown.status_code == 202
    assert sent_emails == [], "neither case should send anything"
