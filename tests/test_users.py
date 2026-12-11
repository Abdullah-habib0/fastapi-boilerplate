"""The Profile and Settings screens, and the endpoints they call."""

import pytest

REGISTER = {
    "full_name": "Alexander Daniel",
    "email": "me@example.com",
    "phone": "+1 555 125 365",
    "password": "supersecret1",
    "accept_terms": True,
}


async def signed_in(client, api):
    tokens = (await client.post(f"{api}/auth/register", json=REGISTER)).json()
    return tokens, {"Authorization": f"Bearer {tokens['access_token']}"}


@pytest.mark.parametrize(
    "headers,expected_code",
    [
        ({}, "MISSING_TOKEN"),
        ({"Authorization": "Bearer nonsense"}, "INVALID_TOKEN"),
    ],
    ids=["no token", "garbage token"],
)
async def test_me_requires_a_valid_access_token(
    client, api, sent_emails, headers, expected_code
):
    response = await client.get(f"{api}/users/me", headers=headers)
    assert response.status_code == 401
    assert response.json()["error"]["code"] == expected_code


async def test_a_refresh_token_is_not_accepted_as_an_access_token(
    client, api, sent_emails
):
    tokens, _ = await signed_in(client, api)
    response = await client.get(
        f"{api}/users/me",
        headers={"Authorization": f"Bearer {tokens['refresh_token']}"},
    )
    assert response.status_code == 401


async def test_me_returns_the_profile_without_anything_internal(
    client, api, sent_emails
):
    _, headers = await signed_in(client, api)
    body = (await client.get(f"{api}/users/me", headers=headers)).json()

    assert body["email"] == "me@example.com"
    for hidden in ("password_hash", "is_active", "deleted_at"):
        assert hidden not in body


async def test_patch_changes_only_the_fields_that_were_sent(client, api, sent_emails):
    """Sending just the name must not wipe the phone number."""
    _, headers = await signed_in(client, api)

    body = (
        await client.patch(
            f"{api}/users/me", headers=headers, json={"full_name": "Alex D."}
        )
    ).json()

    assert body["full_name"] == "Alex D."
    assert body["phone"] == "+1 555 125 365"


async def test_changing_the_password_requires_the_old_one(client, api, sent_emails):
    _, headers = await signed_in(client, api)

    response = await client.post(
        f"{api}/users/me/change-password",
        headers=headers,
        json={"current_password": "wrongpassword", "new_password": "newpassword9"},
    )
    assert response.status_code == 401
    assert response.json()["error"]["code"] == "INVALID_CREDENTIALS"


async def test_changing_the_password_signs_every_device_out(client, api, sent_emails):
    tokens, headers = await signed_in(client, api)

    response = await client.post(
        f"{api}/users/me/change-password",
        headers=headers,
        json={"current_password": "supersecret1", "new_password": "newpassword9"},
    )
    assert response.status_code == 204

    refresh = await client.post(
        f"{api}/auth/refresh", json={"refresh_token": tokens["refresh_token"]}
    )
    assert refresh.status_code == 401

    login = await client.post(
        f"{api}/auth/login", json={"email": REGISTER["email"], "password": "newpassword9"}
    )
    assert login.status_code == 200


async def test_deleting_needs_the_password(client, api, sent_emails):
    """An unlocked phone on a desk should not be enough to destroy an account."""
    _, headers = await signed_in(client, api)

    response = await client.request(
        "DELETE", f"{api}/users/me", headers=headers, json={"password": "wrongpassword"}
    )
    assert response.status_code == 401


async def test_deleting_takes_effect_immediately_and_frees_the_email(
    client, api, sent_emails
):
    _, headers = await signed_in(client, api)

    deleted = await client.request(
        "DELETE", f"{api}/users/me", headers=headers, json={"password": "supersecret1"}
    )
    assert deleted.status_code == 204

    # Not "in fifteen minutes when the access token expires".
    after = await client.get(f"{api}/users/me", headers=headers)
    assert after.status_code == 401

    again = await client.post(f"{api}/auth/register", json=REGISTER)
    assert again.status_code == 201


async def test_accept_terms_records_the_current_version(client, api, sent_emails):
    _, headers = await signed_in(client, api)
    body = (await client.post(f"{api}/users/me/accept-terms", headers=headers)).json()
    assert body["terms_accepted_at"] is not None
