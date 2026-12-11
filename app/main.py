"""The FastAPI application.

Run it with:

    uvicorn app.main:app --reload --port 8000 --no-proxy-headers

"""

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.v1.router import v1_router
from app.core.config import settings
from app.core.errors import register_exception_handlers
from app.core.logging import configure_logging
from app.core.middleware import add_request_logging
from app.db.session import engine

logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Runs once on startup, and again on shutdown after the yield."""
    configure_logging(debug=settings.DEBUG)
    logger.info("Starting %s (env=%s)", settings.PROJECT_NAME, settings.ENV)

    yield

    # Close the pooled database connections cleanly.
    await engine.dispose()
    logger.info("Shutdown complete")


app = FastAPI(
    title=settings.PROJECT_NAME,
    version="1.0.0",
    description="",
    openapi_url=f"{settings.API_V1_PREFIX}/openapi.json",
    docs_url="/docs",
    redoc_url=None,
    lifespan=lifespan,
)

# Logs every request with its id and how long it took.
add_request_logging(app)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
    expose_headers=["X-Request-ID"],
)

# Turns every error into the one {"error": {...}} response shape.
register_exception_handlers(app)

app.include_router(v1_router, prefix=settings.API_V1_PREFIX)
