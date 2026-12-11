"""Unit tests for the limiter itself. No database, no HTTP."""

import pytest

from app.core.errors import TooManyRequests
from app.core.rate_limit import InMemoryRateLimiter


def test_allows_up_to_the_limit_then_refuses():
    limiter = InMemoryRateLimiter()
    for _ in range(3):
        limiter.check("key", limit=3, window_seconds=60)

    with pytest.raises(TooManyRequests) as exc:
        limiter.check("key", limit=3, window_seconds=60)
    assert exc.value.details["retry_after_seconds"] > 0


def test_keys_are_counted_separately():
    """One user hitting a limit must not lock out everybody else."""
    limiter = InMemoryRateLimiter()
    limiter.check("a", limit=1, window_seconds=60)
    limiter.check("b", limit=1, window_seconds=60)

    with pytest.raises(TooManyRequests):
        limiter.check("a", limit=1, window_seconds=60)


def test_hits_expire_out_of_the_window():
    limiter = InMemoryRateLimiter()
    limiter.check("key", limit=1, window_seconds=0)
    # A zero-length window means the previous hit has already aged out.
    limiter.check("key", limit=1, window_seconds=0)
