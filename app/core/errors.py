"""Error handling.

Every failure the API returns looks the same, so the mobile app writes one
error handler instead of one per endpoint:

    {"error": {"code": "NOT_FOUND", "message": "..."}}

"details" is added only when there is something structured to say, such as
which fields failed validation.
"""

import logging

from fastapi import FastAPI, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException

logger = logging.getLogger(__name__)


def error_response(status_code: int, code: str, message: str, details=None) -> JSONResponse:
    """Build the one response shape every error uses."""
    error = {"code": code, "message": message}
    if details is not None:
        error["details"] = details
    return JSONResponse(status_code=status_code, content={"error": error})


class AppError(Exception):
    """Base class for errors we raise on purpose.

    Raise a subclass from anywhere and it becomes the right HTTP response:

        raise NotFound("No user with that id.")
    """

    status_code = status.HTTP_400_BAD_REQUEST
    code = "BAD_REQUEST"
    message = "The request could not be processed."

    def __init__(self, message=None, code=None, status_code=None, details=None):
        self.message = message or self.message
        self.code = code or self.code
        self.status_code = status_code or self.status_code
        self.details = details
        super().__init__(self.message)


class BadRequest(AppError):
    pass


class Unauthorized(AppError):
    status_code = status.HTTP_401_UNAUTHORIZED
    code = "UNAUTHORIZED"
    message = "Authentication is required."


class Forbidden(AppError):
    status_code = status.HTTP_403_FORBIDDEN
    code = "FORBIDDEN"
    message = "You do not have access to this resource."


class NotFound(AppError):
    status_code = status.HTTP_404_NOT_FOUND
    code = "NOT_FOUND"
    message = "The requested resource was not found."


class Conflict(AppError):
    status_code = status.HTTP_409_CONFLICT
    code = "CONFLICT"
    message = "The resource is in a conflicting state."


class TooManyRequests(AppError):
    status_code = status.HTTP_429_TOO_MANY_REQUESTS
    code = "TOO_MANY_REQUESTS"
    message = "Too many requests. Please try again later."


class ServiceUnavailable(AppError):
    status_code = status.HTTP_503_SERVICE_UNAVAILABLE
    code = "SERVICE_UNAVAILABLE"
    message = "A service this request depends on is unavailable."


# --- Handlers: one per kind of error FastAPI can hand us ---------------------

async def handle_app_error(request: Request, exc: AppError) -> JSONResponse:
    """Errors we raised ourselves. Already carry the right code and status."""
    return error_response(exc.status_code, exc.code, exc.message, exc.details)


async def handle_validation_error(request: Request, exc: RequestValidationError) -> JSONResponse:
    """A request body or query string that did not match the schema."""
    details = []
    for error in exc.errors():
        # error["loc"] looks like ("body", "email"); drop the first part.
        field = ".".join(str(part) for part in error["loc"][1:])
        details.append({"field": field or None, "message": error["msg"]})

    return error_response(
        # Renamed from HTTP_422_UNPROCESSABLE_ENTITY in newer Starlette.
        422,
        "VALIDATION_ERROR",
        "One or more fields are invalid.",
        details,
    )


async def handle_http_exception(request: Request, exc: HTTPException) -> JSONResponse:
    """Errors raised by FastAPI itself, such as an unknown route."""
    codes = {
        401: "UNAUTHORIZED",
        403: "FORBIDDEN",
        404: "NOT_FOUND",
        405: "METHOD_NOT_ALLOWED",
    }
    code = codes.get(exc.status_code, "HTTP_ERROR")
    return error_response(exc.status_code, code, str(exc.detail))


async def handle_unexpected_error(request: Request, exc: Exception) -> JSONResponse:
    """Anything we did not anticipate.

    Log the real cause for ourselves; tell the client nothing about internals.
    """
    logger.exception("Unhandled error on %s %s", request.method, request.url.path)
    return error_response(
        status.HTTP_500_INTERNAL_SERVER_ERROR,
        "INTERNAL_ERROR",
        "Something went wrong. Please try again.",
    )


def register_exception_handlers(app: FastAPI) -> None:
    app.add_exception_handler(AppError, handle_app_error)
    app.add_exception_handler(RequestValidationError, handle_validation_error)
    app.add_exception_handler(HTTPException, handle_http_exception)
    app.add_exception_handler(Exception, handle_unexpected_error)
