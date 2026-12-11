"""What every database table inherits from."""

from sqlalchemy import MetaData
from sqlalchemy.orm import DeclarativeBase

# Name indexes and constraints ourselves, rather than letting Postgres invent
# them. Without this, Alembic generates a different name each time and
# migrations become hard to read.
NAMING_CONVENTION = {
    "ix": "ix_%(column_0_label)s",
    "uq": "uq_%(table_name)s_%(column_0_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
    "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
    "pk": "pk_%(table_name)s",
}


class Base(DeclarativeBase):
    """The parent class of every table. Alembic reads Base.metadata."""

    metadata = MetaData(naming_convention=NAMING_CONVENTION)
