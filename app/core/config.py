"""All application settings.

Values come from environment variables, falling back to `.env`.
Nothing else in the app calls os.getenv — import `settings` from here instead.
"""

from functools import lru_cache
from typing import Literal
from uuid import uuid4

from pydantic import model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy.engine import make_url

# Shorter than this is not worth signing with: HS256 keys should have at least
# as much entropy as the hash they feed. Generate one with:
#     python -c "import secrets; print(secrets.token_hex(32))"
MIN_JWT_SECRET_LENGTH = 32

# Options that belong to libpq (the C client). asyncpg raises an error if it
# sees them in the URL, so they are removed and translated in connect_args().
LIBPQ_ONLY_OPTIONS = ("sslmode", "channel_binding", "pgbouncer")

SSLMODES_THAT_REQUIRE_SSL = ("require", "verify-ca", "verify-full")


def to_asyncpg_url(database_url: str) -> str:
    """Rewrite a plain Postgres URL into one SQLAlchemy + asyncpg accepts.

    Lets you paste a Neon connection string verbatim:

        postgresql://u:p@host/db?sslmode=require&channel_binding=require
     -> postgresql+asyncpg://u:p@host/db
    """
    url = make_url(database_url)

    if url.drivername in ("postgres", "postgresql"):
        url = url.set(drivername="postgresql+asyncpg")

    query = {
        name: value
        for name, value in url.query.items()
        if name not in LIBPQ_ONLY_OPTIONS
    }
    return url.set(query=query).render_as_string(hide_password=False)


def unique_statement_name() -> str:
    """A fresh prepared-statement name for every statement.

    Needed behind PgBouncer, where a reused name can collide with one another
    client already registered on the same server connection.
    """
    return f"__asyncpg_{uuid4()}__"


def connect_args(database_url: str) -> dict:
    """Extra keyword arguments for asyncpg, worked out from the URL."""
    url = make_url(database_url)
    host = url.host or ""
    args: dict = {}

    needs_ssl = (
        url.query.get("sslmode") in SSLMODES_THAT_REQUIRE_SSL
        or host.endswith("neon.tech")
    )
    if needs_ssl:
        args["ssl"] = "require"

    # A "-pooler" host is Neon's pooled endpoint, which is PgBouncer in
    # transaction mode. It cannot keep prepared statements between queries.
    if "-pooler." in host:
        args["statement_cache_size"] = 0
        args["prepared_statement_name_func"] = unique_statement_name

    return args


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        # Ignore variables this app does not declare, so an .env shared with
        # other tools does not stop it starting.
        extra="ignore",
    )

    # --- App ---
    PROJECT_NAME: str = "FastAPI App"
    ENV: Literal["local", "dev", "staging", "prod"] = "local"
    DEBUG: bool = True
    API_V1_PREFIX: str = "/api/v1"

    # --- Database ---
    # Required: any Postgres URL, local or a Neon string from the dashboard.
    # Deliberately has no default. A default would let a missing DATABASE_URL
    # start the app anyway and quietly point it at the wrong database; with
    # none, a misconfigured environment fails immediately and says so.
    DATABASE_URL: str
    DB_ECHO: bool = False
    DB_POOL_SIZE: int = 5
    DB_MAX_OVERFLOW: int = 10

    # Drop and reopen connections older than this, so a database that suspends
    # when idle (Neon does) never hands us a dead one.
    DB_POOL_RECYCLE_SECONDS: int = 300

    # Test each pooled connection before using it. Costs one extra round trip:
    # about 1ms next to the database, about 1 second from another continent.
    # False for local development, true in production.
    DB_POOL_PRE_PING: bool = True

    # --- Auth ---
    # Required, like DATABASE_URL: there is no safe default for a signing key,
    # and a placeholder that reached production would let anyone mint tokens.
    JWT_SECRET: str
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_TTL_MINUTES: int = 15
    REFRESH_TOKEN_TTL_DAYS: int = 7

    # The version of the terms currently shown to users. Stamped onto a user
    # when they accept, so changing the terms can prompt them again.
    TERMS_VERSION: str = "1"

    # --- Email ---
    # "console" logs the message instead of sending it. A real backend
    # ("ses", "smtp") arrives when there is a domain to send from.
    EMAIL_BACKEND: Literal["console"] = "console"
    EMAIL_FROM: str = "Example <no-reply@example.com>"

    # --- OTP ---
    # Six digits is a million possibilities against four digits' ten thousand.
    # Drop to four only if a design calls for it, and keep the limits below.
    OTP_LENGTH: int = 6
    OTP_TTL_MINUTES: int = 10
    OTP_MAX_ATTEMPTS: int = 5

    # How many codes one email address can be sent in OTP_WINDOW_MINUTES.
    # The per-code attempt limit is not enough on its own: without this, an
    # attacker just requests a new code after every five guesses.
    OTP_MAX_PER_EMAIL: int = 3
    OTP_WINDOW_MINUTES: int = 15

    # Per caller address, across all OTP endpoints.
    RATE_LIMIT_OTP_PER_IP: int = 10
    RATE_LIMIT_OTP_WINDOW_SECONDS: int = 3600

    # Whether to believe X-Forwarded-For when working out the caller's address.
    # True only when a proxy or load balancer sits in front and sets it: any
    # client can put whatever it likes in that header, so trusting it while
    # exposed directly lets one attacker look like a new IP every request and
    # defeat the per-IP limits entirely.
    TRUST_PROXY_HEADERS: bool = False

    # Per caller address, on login.
    RATE_LIMIT_LOGIN_PER_IP: int = 10
    RATE_LIMIT_LOGIN_WINDOW_SECONDS: int = 900

    # Lifetime of the token handed out after a code is verified, which the
    # Reset Password screen sends back. Short: the user is already on it.
    PASSWORD_RESET_TOKEN_TTL_MINUTES: int = 10

    # --- HTTP ---
    # Comma separated. Kept as a string because pydantic-settings tries to parse
    # list-typed values as JSON, which "*" is not.
    CORS_ORIGINS: str = "*"

    @property
    def cors_origins(self) -> list[str]:
        return [origin.strip() for origin in self.CORS_ORIGINS.split(",") if origin.strip()]

    @property
    def database_url(self) -> str:
        return to_asyncpg_url(self.DATABASE_URL)

    @property
    def database_connect_args(self) -> dict:
        return connect_args(self.DATABASE_URL)

    @model_validator(mode="after")
    def refuse_unsafe_production_settings(self) -> "Settings":
        if self.ENV in ("staging", "prod"):
            if len(self.JWT_SECRET) < MIN_JWT_SECRET_LENGTH:
                raise ValueError(
                    f"JWT_SECRET must be at least {MIN_JWT_SECRET_LENGTH} characters"
                )
            if "*" in self.cors_origins:
                raise ValueError("CORS_ORIGINS must not be '*' outside local development")
        return self


@lru_cache
def get_settings() -> Settings:
    """Cached so the .env file is read once, not on every import."""
    return Settings()


settings = get_settings()
