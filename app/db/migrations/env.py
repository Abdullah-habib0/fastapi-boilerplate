"""Alembic runs this file to get a database connection and the table metadata.

Standard Alembic setup, with two changes:
  - it uses the app's own engine, so migrations connect exactly like the app
  - the URL comes from app settings rather than alembic.ini
"""

import asyncio
from logging.config import fileConfig

from alembic import context

from app.db.base import Base
from app.db.session import engine

# Every feature's models must be imported here, even though nothing below uses
# them: "alembic revision --autogenerate" only sees tables that have been
# imported. Add a line for each new feature.
from app.features.auth import models as auth_models  # noqa: F401
from app.features.users import models as users_models  # noqa: F401

config = context.config

if config.config_file_name is not None:
    fileConfig(config.config_file_name)

# The tables Alembic compares against the real database.
target_metadata = Base.metadata


def run_migrations(connection):
    context.configure(
        connection=connection,
        target_metadata=target_metadata,
        # Notice column type and default changes, not just added/dropped columns.
        compare_type=True,
        compare_server_default=True,
    )
    with context.begin_transaction():
        context.run_migrations()


async def main():
    async with engine.connect() as connection:
        await connection.run_sync(run_migrations)
    await engine.dispose()


asyncio.run(main())
