"""Request logging.

Every request gets an id, returned in the X-Request-ID header and printed in
the log line. When someone reports a failure, that id finds it in the logs.
"""

import logging
import time
from uuid import uuid4

from fastapi import FastAPI, Request

logger = logging.getLogger("app.request")

REQUEST_ID_HEADER = "X-Request-ID"


def add_request_logging(app: FastAPI) -> None:
    @app.middleware("http")
    async def log_requests(request: Request, call_next):
        # Reuse the caller's id if it sent one, so requests can be traced
        # across services.
        request_id = request.headers.get(REQUEST_ID_HEADER) or uuid4().hex[:12]

        started_at = time.perf_counter()
        response = await call_next(request)
        elapsed_ms = (time.perf_counter() - started_at) * 1000

        response.headers[REQUEST_ID_HEADER] = request_id
        logger.info(
            "%s %s -> %s (%.0f ms) [%s]",
            request.method,
            request.url.path,
            response.status_code,
            elapsed_ms,
            request_id,
        )
        return response
