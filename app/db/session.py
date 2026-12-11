"""The database connection and the session each request uses."""

from collections.abc import AsyncIterator

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.core.config import settings

# One engine for the whole app. It holds a pool of connections and is shared;
# do not create another one.
engine = create_async_engine(
    settings.database_url,
    connect_args=settings.database_connect_args,
    echo=settings.DB_ECHO,
    pool_size=settings.DB_POOL_SIZE,
    max_overflow=settings.DB_MAX_OVERFLOW,
    pool_recycle=settings.DB_POOL_RECYCLE_SECONDS,
    pool_pre_ping=settings.DB_POOL_PRE_PING,
)

SessionLocal = async_sessionmaker(
    bind=engine,
    class_=AsyncSession,
    # Keep objects usable after commit, instead of reloading them from the
    # database the next time an attribute is read.
    expire_on_commit=False,
    autoflush=False,
)


async def get_db() -> AsyncIterator[AsyncSession]:
    """Give the endpoint a session; commit if it succeeded, roll back if not.

    Used as a FastAPI dependency:

        async def endpoint(db: AsyncSession = Depends(get_db)):
    """
    async with SessionLocal() as session:
        try:
            yield session
            await session.commit()
        except Exception:
            await session.rollback()
            raise
