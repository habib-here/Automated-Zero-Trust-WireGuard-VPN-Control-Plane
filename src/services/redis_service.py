"""
Redis Service — Token blacklisting and rate limit state management.

Security features:
- Blacklists JWT tokens on logout (prevents token replay)
- Tracks MFA attempt counts per user (3 attempts max)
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


# --- MFA Attempt Tracking ---

async def increment_mfa_attempts(user_id: str) -> int:
    """
    Track failed MFA attempts for a user.
    Input: user UUID string
    Output: current attempt count
    Security: After 3 failed attempts, session is invalidated (NFR2).
    """
    key = f"mfa_attempts:{user_id}"
    count = await _redis_pool.incr(key)
    if count == 1:
        # Set 5-minute window for MFA attempts
        await _redis_pool.expire(key, 300)
    return count


async def get_mfa_attempts(user_id: str) -> int:
    """Get current MFA attempt count for a user."""
    result = await _redis_pool.get(f"mfa_attempts:{user_id}")
    return int(result) if result else 0


async def reset_mfa_attempts(user_id: str) -> None:
    """Reset MFA attempt counter after successful verification."""
    await _redis_pool.delete(f"mfa_attempts:{user_id}")
