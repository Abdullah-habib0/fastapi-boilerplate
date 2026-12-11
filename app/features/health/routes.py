"""Health checks.

Also the smallest example of how a feature is laid out: routes.py handles HTTP,
and anything more involved goes in service.py / repository.py next to it.
"""

from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.errors import ServiceUnavailable
from app.db.session import get_db

router = APIRouter(prefix="/health", tags=["health"])


class HealthResponse(BaseModel):
    status: str
    env: str
    service: str


class DatabaseHealthResponse(BaseModel):
    status: str
    database: str


@router.get("", response_model=HealthResponse, summary="Is the API running?")
async def health():
    """Deliberately does not touch the database, so it stays fast and cheap."""
    return HealthResponse(status="ok", env=settings.ENV, service=settings.PROJECT_NAME)


@router.get("/db", response_model=DatabaseHealthResponse, summary="Can the API reach Postgres?")
async def database_health(db: AsyncSession = Depends(get_db)):
    try:
        await db.execute(text("SELECT 1"))
    except Exception as error:
        raise ServiceUnavailable(
            "Database is unreachable.", code="DATABASE_UNAVAILABLE"
        ) from error

    return DatabaseHealthResponse(status="ok", database="reachable")
