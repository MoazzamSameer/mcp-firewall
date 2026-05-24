from __future__ import annotations

import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Deque, Dict, Protocol

from fastapi import HTTPException, status
from redis import Redis
from redis.exceptions import RedisError


class RateLimiter(Protocol):
    def check(self, key: str) -> None:
        ...


@dataclass
class SlidingWindowRateLimiter:
    limit: int
    window_seconds: int = 60
    _events: Dict[str, Deque[float]] = field(default_factory=lambda: defaultdict(deque))

    def check(self, key: str) -> None:
        now = time.time()
        events = self._events[key]
        while events and events[0] <= now - self.window_seconds:
            events.popleft()
        if len(events) >= self.limit:
            raise_rate_limit_exceeded()
        events.append(now)


@dataclass
class RedisFixedWindowRateLimiter:
    redis: Redis
    limit: int
    window_seconds: int = 60
    namespace: str = "mcp-firewall:rate-limit"
    fail_open: bool = False

    def check(self, key: str) -> None:
        now = int(time.time())
        window = now // self.window_seconds
        redis_key = f"{self.namespace}:{key}:{window}"
        try:
            count = self.redis.incr(redis_key)
            if count == 1:
                self.redis.expire(redis_key, self.window_seconds + 5)
        except RedisError:
            if self.fail_open:
                return
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Rate limiter is unavailable.",
            )
        if count > self.limit:
            raise_rate_limit_exceeded()


def build_rate_limiter(
    limit: int,
    redis_url: str = "",
    fail_open: bool = False,
    window_seconds: int = 60,
) -> RateLimiter:
    if redis_url:
        return RedisFixedWindowRateLimiter(
            redis=Redis.from_url(redis_url, decode_responses=True),
            limit=limit,
            window_seconds=window_seconds,
            fail_open=fail_open,
        )
    return SlidingWindowRateLimiter(limit=limit, window_seconds=window_seconds)


def raise_rate_limit_exceeded() -> None:
    raise HTTPException(
        status_code=status.HTTP_429_TOO_MANY_REQUESTS,
        detail="Rate limit exceeded for this tenant or principal.",
    )
