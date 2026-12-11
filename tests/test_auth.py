"""Register, login, refresh and logout, over HTTP."""

import pytest

REGISTER = {
    "full_name": "Alexander Daniel",
    "email": "alex@example.com",
    "phone": "+1 555 125 365",
    "password": "supersecret1",
    "accept_terms": True,
}


async def register(client, api, **overrides):
    return await client.post(f"{api}/auth/register", json={**REGISTER, **overrides})


async def test_register_returns_tokens_and_the_user(client, api, sent_emails):
    response = await register(client, api)
    assert response.status_code == 201

    body = response.json()
    assert body["token_type"] == "bearer"
    assert body["expires_in"] > 0
    assert body["user"]["email"] == "alex@example.com"
    assert "password" not in str(body), "no password material may be returned"


async def test_register_sends_a_verification_code(client, api, sent_emails):
    await register(client, api)
    assert len(sent_emails) == 1
    assert sent_emails[0]["to"] == "alex@example.com"


async def test_register_rejects_a_duplicate_email(client, api, sent_emails):
    await register(client, api)
    response = await register(client, api, full_name="Someone Else")

    assert response.status_code == 409
    assert response.json()["error"]["code"] == "EMAIL_ALREADY_REGISTERED"


async def test_register_requires_accepting_the_terms(client, api, sent_emails):
    response = await register(client, api, accept_terms=False)
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "TERMS_NOT_ACCEPTED"


@pytest.mark.parametrize(
    "field,value",
    [("email", "not-an-email"), ("password", "short"), ("full_name", "")],
)
async def test_register_validates_its_input(client, api, sent_emails, field, value):
    response = await register(client, api, **{field: value})
    assert response.status_code == 422

    error = response.json()["error"]
    assert error["code"] == "VALIDATION_ERROR"
    assert any(detail["field"] == field for detail in error["details"])


async def test_login_ignores_the_case_of_the_email(client, api, sent_emails):
    """Phone keyboards capitalise the first letter."""
    await register(client, api)
    response = await client.post(
        f"{api}/auth/login",
        json={"email": "ALEX@EXAMPLE.COM", "password": "supersecret1"},
    )
    assert response.status_code == 200


@pytest.mark.parametrize(
    "email,password",
    [
        ("alex@example.com", "wrongpassword"),
        ("nobody@example.com", "supersecret1"),
    ],
    ids=["wrong password", "unknown email"],
)
async def test_login_gives_the_same_error_either_way(
    client, api, sent_emails, email, password
):
    """Distinguishable errors would reveal which addresses have accounts."""
    await register(client, api)
    response = await client.post(
        f"{api}/auth/login", json={"email": email, "password": password}
    )
    assert response.status_code == 401
    assert response.json()["error"]["code"] == "INVALID_CREDENTIALS"


async def test_refresh_rotates_the_token(client, api, sent_emails):
    old = (await register(client, api)).json()["refresh_token"]

    response = await client.post(f"{api}/auth/refresh", json={"refresh_token": old})
    assert response.status_code == 200
    assert response.json()["refresh_token"] != old


async def test_replaying_a_rotated_token_kills_every_session(client, api, sent_emails):
    """A token that was already used suggests it was stolen."""
    first = (await register(client, api)).json()["refresh_token"]
    second = (
        await client.post(f"{api}/auth/refresh", json={"refresh_token": first})
    ).json()["refresh_token"]

    replay = await client.post(f"{api}/auth/refresh", json={"refresh_token": first})
    assert replay.status_code == 401
    assert replay.json()["error"]["code"] == "TOKEN_REVOKED"

    # The legitimate token must die too, or the thief keeps their access.
    after = await client.post(f"{api}/auth/refresh", json={"refresh_token": second})
    assert after.status_code == 401


async def test_logout_revokes_the_token_and_never_fails(client, api, sent_emails):
    token = (await register(client, api)).json()["refresh_token"]

    assert (await client.post(f"{api}/auth/logout", json={"refresh_token": token})).status_code == 204
    # Logging out twice is not an error.
    assert (await client.post(f"{api}/auth/logout", json={"refresh_token": token})).status_code == 204
    assert (await client.post(f"{api}/auth/logout", json={"refresh_token": "nonsense"})).status_code == 204

    refresh = await client.post(f"{api}/auth/refresh", json={"refresh_token": token})
    assert refresh.status_code == 401
