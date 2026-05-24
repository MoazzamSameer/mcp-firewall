import pytest
from redis.exceptions import RedisError

from mcp_firewall.rate_limit import RedisFixedWindowRateLimiter, SlidingWindowRateLimiter, build_rate_limiter


def test_rate_limiter_blocks_after_limit():
    limiter = SlidingWindowRateLimiter(limit=1, window_seconds=60)

    limiter.check("tenant:principal")

    with pytest.raises(Exception):
        limiter.check("tenant:principal")


class FakeRedis:
    def __init__(self):
        self.values = {}
        self.expirations = {}

    def incr(self, key):
        self.values[key] = self.values.get(key, 0) + 1
        return self.values[key]

    def expire(self, key, seconds):
        self.expirations[key] = seconds


class FailingRedis:
    def incr(self, key):
        raise RedisError("offline")

    def expire(self, key, seconds):
        raise RedisError("offline")


def test_redis_rate_limiter_blocks_after_limit():
    limiter = RedisFixedWindowRateLimiter(redis=FakeRedis(), limit=1, window_seconds=60)

    limiter.check("tenant:principal")

    with pytest.raises(Exception):
        limiter.check("tenant:principal")


def test_redis_rate_limiter_can_fail_open():
    limiter = RedisFixedWindowRateLimiter(redis=FailingRedis(), limit=1, fail_open=True)

    limiter.check("tenant:principal")


def test_rate_limiter_factory_uses_memory_without_redis_url():
    limiter = build_rate_limiter(limit=1)

    assert isinstance(limiter, SlidingWindowRateLimiter)
