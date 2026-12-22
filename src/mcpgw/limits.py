"""Per-minute call limits, shared by all gateway instances through Redis."""

import time
from typing import Any

from redis.asyncio import Redis
from redis.exceptions import RedisError

# Counts one call against every key, or against none of them if any key is already full.
_SCRIPT = """
for i, key in ipairs(KEYS) do
  if tonumber(redis.call('GET', key) or '0') >= tonumber(ARGV[i]) then return 0 end
end
for _, key in ipairs(KEYS) do
  redis.call('INCR', key)
  redis.call('EXPIRE', key, 120)
end
return 1
"""


class LimiterUnavailable(Exception):
    """Redis could not answer. Callers must refuse the request."""


class RateLimiter:
    def __init__(self, redis: Redis) -> None:
        self._script: Any = redis.register_script(_SCRIPT)

    async def take(self, limits: dict[str, int]) -> bool:
        """Count a call in the current clock minute. Return False if any limit is used up."""
        minute = int(time.time() // 60)
        keys = [f"mcpgw:{key}:{minute}" for key in limits]
        try:
            return bool(await self._script(keys=keys, args=list(limits.values())))
        except (RedisError, OSError, TimeoutError) as error:
            raise LimiterUnavailable from error
