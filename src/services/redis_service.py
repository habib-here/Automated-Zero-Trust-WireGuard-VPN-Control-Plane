"""
Redis Service — Token blacklisting and rate limit state management.

Security features:
- Blacklists JWT tokens on logout (prevents token replay)
- Counts wrong attempts and remembers used one-time codes
- TTL-based expiry matches token lifetime (auto-cleanup)
- Used by SlowAPI for distributed rate limiting
"""

import redis.asyncio as redis
from config.security_config import settings

# Redis connection pool — shared across the application
_redis_pool: redis.Redis = None


async def init_redis() -> redis.Redis:
    """
    Initialize Redis connection pool on app startup.
    Output: Redis client instance
    Security: Connection pooling prevents resource exhaustion.
    """
    global _redis_pool
    _redis_pool = redis.from_url(
        settings.redis_url,
        encoding="utf-8",
        decode_responses=True,
    )
    return _redis_pool


async def get_redis() -> redis.Redis:
    """Get the Redis client instance."""
    return _redis_pool


async def close_redis():
    """Gracefully close Redis connections on shutdown."""
    global _redis_pool
    if _redis_pool:
        await _redis_pool.close()


# --- Token Blacklisting ---

async def blacklist_token(token: str, expires_in_seconds: int = 900) -> None:
    """
    Add a JWT token to the blacklist (on logout).
    Input: JWT token string, TTL in seconds (default 15 min = access token lifetime)
    Security: Prevents use of stolen tokens after user logs out.
    """
    await _redis_pool.setex(f"blacklist:{token}", expires_in_seconds, "1")


async def is_token_blacklisted(token: str) -> bool:
    """
    Check if a JWT token has been blacklisted.
    Input: JWT token string
    Output: True if blacklisted (user logged out)
    Security: Checked on every authenticated request.
    """
    result = await _redis_pool.get(f"blacklist:{token}")
    return result is not None


# --- Counting Wrong Attempts ---

async def count_failure(key: str, seconds: int) -> int:
    """
    Count one attempt and return the total. Each new one restarts the time.
    Security: INCR is atomic, so attempts made at the same time all count.
    """
    async with _redis_pool.pipeline(transaction=True) as pipe:
        count, _ = await pipe.incr(f"failures:{key}").expire(f"failures:{key}", seconds).execute()
    return count


async def get_failures(key: str) -> int:
    return int(await _redis_pool.get(f"failures:{key}") or 0)


async def clear_failures(key: str) -> None:
    await _redis_pool.delete(f"failures:{key}")


# --- One-Time Codes Work Once ---

async def claim_totp_step(user_id: str, step: int, purpose: str, reusable: bool) -> bool:
    """
    Use up the one-time code of a 30-second step.
    Output: True for the first use, and for more uses with the same purpose if
    that is allowed
    Security: SET NX is atomic, so of two requests at once only one gets it.
    """
    key = f"totp_used:{user_id}:{step}"
    if await _redis_pool.set(key, purpose, nx=True, ex=120):
        return True
    return reusable and await _redis_pool.get(key) == purpose
