# FastAPI Boilerplate

A starting point for an API with authentication already built and tested:
register, sign in, refresh tokens with rotation and theft detection, one-time
codes by email for password reset and address verification, profile editing,
and account deletion.

Async SQLAlchemy on Postgres, Alembic migrations, 48 tests.

## Start a new project from this

```powershell
python -m venv venv
.\venv\Scripts\python.exe -m pip install -r requirements.txt

copy .env.example .env
# then edit .env:
#   DATABASE_URL  - any Postgres URL, pasted verbatim from a hosted provider
#   JWT_SECRET    - python -c "import secrets; print(secrets.token_hex(32))"
#   PROJECT_NAME  - shows up in /docs and the health endpoint

.\venv\Scripts\python.exe -m alembic upgrade head
.\venv\Scripts\python.exe -m uvicorn app.main:app --reload --port 8000 --no-proxy-headers
```

Then http://localhost:8000/docs.

`--no-proxy-headers` matters. Uvicorn otherwise replaces the caller's address
with whatever `X-Forwarded-For` says, for any client it is configured to trust
(`127.0.0.1` by default). With no proxy in front, that lets a caller invent a
new address on every request and walk past the per-IP rate limits.

## What you get

```
GET    /api/v1/health                   is the process up
GET    /api/v1/health/db                can it reach Postgres

POST   /api/v1/auth/register            create an account
POST   /api/v1/auth/login               sign in
POST   /api/v1/auth/refresh             new token pair, old one revoked
POST   /api/v1/auth/logout              sign out one device

POST   /api/v1/auth/forgot-password     email a reset code
POST   /api/v1/auth/otp/resend          new code, old one dies
POST   /api/v1/auth/otp/verify          check the code, get a reset token
POST   /api/v1/auth/reset-password      set a new password

POST   /api/v1/auth/verify-email        confirm an address
POST   /api/v1/auth/verify-email/resend new verification code

GET    /api/v1/users/me                 the signed-in user
PATCH  /api/v1/users/me                 update name or phone
POST   /api/v1/users/me/change-password
POST   /api/v1/users/me/accept-terms
DELETE /api/v1/users/me
```

Three tables: `users`, `refresh_tokens`, `otp_codes`.

## Layout

```
app/
  main.py              builds the app: logging, middleware, error handlers, routes
  api/
    v1.py -> router.py  the one place every v1 route is registered
  core/
    config.py          all settings; nothing else reads environment variables
    security.py        Argon2 passwords, JWTs, keyed one-time codes
    errors.py          error classes + the single error response shape
    logging.py         log format and levels
    middleware.py      request id and per-request log line
    rate_limit.py      sliding-window limiter
  db/
    base.py            the declarative base every table inherits
    session.py         the engine, and get_db() for endpoints to depend on
    migrations/        alembic
  features/
    <name>/
      routes.py        HTTP only: read the request, call the service, return
      schemas.py       request and response shapes
      service.py       business logic
      repository.py    database queries
      models.py        database tables
      deps.py          dependencies this feature provides
  integrations/
    email.py           sending email; console backend for development
```

`features/health/` is the smallest example of that shape.

**One rule:** a feature may import another feature's `service` or `deps`, never
its `repository` or `models`. That is what stops this collapsing into one
enormous module.

### Adding a feature

1. `mkdir app/features/<name>` with `routes.py`, `schemas.py`, `service.py`,
   `repository.py`, `models.py`.
2. Register the router in `app/api/v1/router.py`.
3. Import the models in `app/db/migrations/env.py`, or autogenerate produces an
   empty migration.
4. `alembic revision --autogenerate -m "..."`, read the file, `alembic upgrade head`.

## Tests

```powershell
.\venv\Scripts\python.exe -m pytest -q
```

Each test runs inside a transaction that is rolled back afterwards, so nothing
is committed and the suite can point at a real database. Set
`TEST_DATABASE_URL` to use a separate one; it falls back to `DATABASE_URL`.

Two things that are easy to get wrong when adding tests:

- `pytest.ini` puts every test on **one event loop**. The engine is created
  once, and a connection opened on one loop cannot be used from another —
  asyncpg reports "another operation is in progress", and only when tests run
  together, never alone.
- The session uses `join_transaction_mode="create_savepoint"`, so the two
  places where the service commits on purpose (refresh-token theft detection,
  and the one-time-code attempt counter) release a savepoint instead of
  escaping the rollback.

## Decisions worth knowing before you change them

**Passwords use Argon2id; refresh tokens are SHA-256.** Different problems.
A password is low-entropy and needs slow, salted hashing. A refresh token is
256 random bits, so there is nothing to guess, and its hash must be
deterministic because rows are looked up by it — a salted hash would never
match, and Argon2 output does not fit the 64-character column.

**Refresh tokens rotate, and replaying a spent one revokes every session.**
A token that was already exchanged suggests it was copied, so the safe reading
is that the account is compromised.

**One-time codes are HMAC'd with the server secret**, and the user id and
purpose are part of the message. A six-digit code has only a million possible
values, so a plain digest could be reversed by anyone who read the table; and
binding the purpose stops a verification code being replayed as a reset code.

**A code survives five wrong guesses, and only three codes are sent per
address per 15 minutes.** The second limit is not optional: without it an
attacker requests a fresh code after every fifth guess and the first limit
means nothing.

**Errors always look like** `{"error": {"code", "message", "details?"}}`, so a
client writes one error handler rather than one per endpoint. `TOKEN_EXPIRED`
and `INVALID_TOKEN` are deliberately distinct: the first means refresh
silently, the second means send the user back to sign-in.

**Deleting an account is a soft delete.** The row stays with the email
anonymised, so the address can be registered again while support can still
investigate. Every user lookup filters `deleted_at IS NULL` inside the
repository, so no caller can forget to.

**`get_current_user` loads the user on every request** rather than trusting the
token's claims, which costs a query and means a deleted or disabled account
stops working immediately instead of when its token happens to expire.

## Before deploying

- **`EMAIL_BACKEND` must not be `console`** — it writes one-time codes into the
  logs. Add a real backend in `app/integrations/email.py`: one class, then
  change the setting.
- **`ENV=prod` refuses to start** with a `JWT_SECRET` under 32 characters or
  `CORS_ORIGINS=*`.
- **`DB_POOL_PRE_PING=true`** once the app runs near its database.
- **Client addresses.** Two settings must agree:

  | | No proxy in front | Behind a proxy |
  |---|---|---|
  | uvicorn | `--no-proxy-headers` | `--forwarded-allow-ips=<proxy ip>`, never `*` |
  | `.env` | `TRUST_PROXY_HEADERS=false` | `TRUST_PROXY_HEADERS=true` |

- **Per-IP rate limits are counted in process memory**, so they reset on
  restart and each worker keeps its own count — `--workers 4` allows four times
  the limit. The per-address code limit is counted in Postgres and is exact
  regardless. Either run a single worker, limit at the edge (nginx, Cloudflare,
  a WAF rule), or move `app/core/rate_limit.py` onto shared storage; only that
  file changes.
- **Nothing prunes `refresh_tokens`.** A row is added per login and per
  refresh. Add a scheduled delete of rows whose `expires_at` passed more than a
  month ago.

## Conventions

- All routes live under `/api/v1`.
- Timestamps are UTC ISO-8601.
- Every response carries `X-Request-ID`; send one to correlate your own logs.
- Emails are stored and compared lowercase (`normalize_email`), because phone
  keyboards capitalise the first letter of a field.
