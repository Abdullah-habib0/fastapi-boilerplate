"""Shared test setup.

Each test runs inside a transaction that is rolled back afterwards, so the
suite can point at a real Postgres database without leaving anything behind.

Set TEST_DATABASE_URL to run against a separate database (a Neon branch, or a
local Postgres). It falls back to DATABASE_URL, which is safe because nothing
is ever committed.
"""

import os

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine

from app.core.config import connect_args, settings, to_asyncpg_url
from app.core.rate_limit import rate_limiter
from app.db.session import get_db
from app.main import app

TEST_DATABASE_URL = os.getenv("TEST_DATABASE_URL", settings.DATABASE_URL)


@pytest.fixture(scope="session")
def test_engine():
    engine = create_async_engine(
        to_asyncpg_url(TEST_DATABASE_URL),
        connect_args=connect_args(TEST_DATABASE_URL),
        pool_pre_ping=False,
    )
    yield engine


@pytest.fixture
async def db(test_engine) -> AsyncSession:
    """A session whose work is thrown away when the test ends.

    The session is bound to a connection with an open transaction, and
    join_transaction_mode="create_savepoint" turns any commit() the application
    makes into a savepoint release. That matters because two places in the
    service commit deliberately (reuse detection, and the OTP attempt counter),
    and a real commit would escape the rollback.
    """
    async with test_engine.connect() as connection:
        transaction = await connection.begin()
        session = AsyncSession(
            bind=connection,
            expire_on_commit=False,
            join_transaction_mode="create_savepoint",
        )
        try:
            yield session
        finally:
            await session.close()
            await transaction.rollback()


@pytest.fixture
async def client(db) -> AsyncClient:
    """An HTTP client that talks to the app in-process, on the test session."""

    async def override_get_db():
        yield db

    app.dependency_overrides[get_db] = override_get_db
    # Counters live in module state and would leak between tests.
    rate_limiter.reset()

    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://test"
    ) as http_client:
        yield http_client

    app.dependency_overrides.clear()


@pytest.fixture
def sent_emails(monkeypatch) -> list[dict]:
    """Collects what would have been emailed, instead of sending it."""
    outbox: list[dict] = []

    class Recorder:
        async def send(self, *, to: str, subject: str, body: str) -> None:
            outbox.append({"to": to, "subject": subject, "body": body})

    # Patched where it is used, not where it is defined: the service imported
    # the object by name, so replacing it in integrations would have no effect.
    monkeypatch.setattr("app.features.auth.service.email_sender", Recorder())
    return outbox


def code_from(outbox: list[dict]) -> str:
    """Pull the digits out of the most recent email."""
    import re

    pattern = r"\b(\d{%d})\b" % settings.OTP_LENGTH
    return re.search(pattern, outbox[-1]["body"]).group(1)


@pytest.fixture
def api() -> str:
    return settings.API_V1_PREFIX
