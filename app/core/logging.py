"""Logging setup: everything goes to stdout in one consistent format."""

import logging
import sys


def configure_logging(debug: bool = False) -> None:
    logging.basicConfig(
        level=logging.DEBUG if debug else logging.INFO,
        format="%(asctime)s %(levelname)-7s %(name)s: %(message)s",
        datefmt="%H:%M:%S",
        stream=sys.stdout,
        # Replace the handlers uvicorn installed, so every line looks the same.
        force=True,
    )

    # Our own middleware logs each request, so uvicorn's version is duplication.
    logging.getLogger("uvicorn.access").disabled = True

    # SQLAlchemy logs every statement at INFO. Too noisy unless DB_ECHO is on.
    logging.getLogger("sqlalchemy.engine").setLevel(logging.WARNING)
