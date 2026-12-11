"""Rate limiting.

Counts requests per key in a sliding window and refuses once a limit is passed.

Storage is a dictionary in this process, which is correct for a single-process
deployment and wrong for anything larger: the counts vanish on restart, and
each worker keeps its own, so N workers allow N times the limit. Replacing the
dictionary with Redis is a change to this file only — every caller uses
`rate_limiter.check(...)` and knows nothing about where counts are kept.
"""

import time
from collections import defaultdict, deque

from fastapi import Request

from app.core.config import settings
from app.core.errors import TooManyRequests


class InMemoryRateLimiter:
    def __init__(self) -> None:
        # key -> timestamps of recent hits, oldest first
        self._hits: dict[str, deque[float]] = defaultdict(deque)

    def check(self, key: str, *, limit: int, window_seconds: int) -> None:
        """Record a hit against `key`, or raise if the limit is already reached."""
        now = time.monotonic()
        cutoff = now - window_seconds
        hits = self._hits[key]

        # Drop everything that has aged out of the window.
        while hits and hits[0] < cutoff:
            hits.popleft()

        if len(hits) >= limit:
            retry_after = int(hits[0] + window_seconds - now) + 1
            raise TooManyRequests(
                "Too many requests. Please try again later.",
                details={"retry_after_seconds": retry_after},
            )

        hits.append(now)

        # A key nobody uses again would otherwise sit in the dictionary
        # forever. Empty ones are cheap to discard.
        if not hits:
            del self._hits[key]

    def reset(self) -> None:
        """Only for tests."""
        self._hits.clear()


rate_limiter = InMemoryRateLimiter()


def client_ip(request: Request) -> str:
    """The caller's address.

    Behind a proxy the socket address belongs to the proxy, and the real client
    is the first entry of X-Forwarded-For. Exposed directly, that header is
    attacker-controlled: anyone can send a different value on every request and
    never hit a per-IP limit. So it is used only when TRUST_PROXY_HEADERS says
    a proxy is actually in front.
    """
    if settings.TRUST_PROXY_HEADERS:
        forwarded = request.headers.get("X-Forwarded-For")
        if forwarded:
            return forwarded.split(",")[0].strip()

    return request.client.host if request.client else "unknown"


def limit_by_ip(bucket: str, *, limit: int, window_seconds: int):
    """A dependency that limits one group of endpoints per caller address.

        @router.post("/login", dependencies=[Depends(limit_by_ip("login", limit=10, window_seconds=900))])

    `bucket` keeps groups separate, so spending your login attempts does not
    also use up your password reset attempts.
    """

    async def dependency(request: Request) -> None:
        rate_limiter.check(
            f"{bucket}:{client_ip(request)}",
            limit=limit,
            window_seconds=window_seconds,
        )

    return dependency
