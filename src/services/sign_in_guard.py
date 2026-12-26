"""
Sign-in Guard — limits guessing without letting outsiders lock admins out.

- Known devices: after a full sign-in the browser gets a signed cookie. Wrong
  attempts from everywhere else can lock the account for new devices only, so
  nobody can keep an admin out by typing wrong passwords on purpose
  (OWASP: Slow Down Online Guessing Attacks with Device Cookies).
- One-time codes work once (RFC 6238, section 5.2).
- Wrong codes count towards the same lock as wrong passwords.

Why it works this way: docs/decisions/sign-in.md
"""

import enum
from datetime import datetime, timedelta, timezone
from typing import Optional
from uuid import UUID, uuid4

import jwt
from fastapi import Request, Response
from sqlalchemy.ext.asyncio import AsyncSession

from config.security_config import settings
from src.models.user import User
from src.services.auth_service import (
    check_and_handle_lockout,
    decode_token,
    get_decrypted_mfa_secret,
    matching_totp_step,
)
from src.services.redis_service import claim_totp_step, count_failure, get_failures

COOKIE = "known_device"
COOKIE_DAYS = 90
MAX_FAILURES = 5  # the same as for the account
LOCK_SECONDS = 30 * 60


# --- Known devices ---

def remember_device(response: Response, user: User) -> None:
    """Give the browser a new device cookie. Call only after a full sign-in."""
    now = datetime.now(timezone.utc)
    token = jwt.encode(
        {
            "sub": str(user.id),
            "iat": now,
            "exp": now + timedelta(days=COOKIE_DAYS),
            "jti": str(uuid4()),
            "type": "known_device",
        },
        settings.jwt_secret_key,
        algorithm=settings.jwt_algorithm,
    )
    response.set_cookie(
        key=COOKIE,
        value=token,
        httponly=True,
        secure=settings.app_env == "production",
        samesite="strict",
        max_age=COOKIE_DAYS * 24 * 60 * 60,
        path="/api/v1/auth",
    )


async def known_device(request: Request, user: User) -> Optional[str]:
    """
    The ID of the device, if this user has signed in on it before.
    Output: None for an unknown device, and for a known one with too many wrong
    attempts. A stolen cookie therefore buys only a few more guesses.
    """
    payload = decode_token(request.cookies.get(COOKIE, ""))
    if (
        payload is None
        or payload.get("type") != "known_device"
        or payload.get("sub") != str(user.id)
    ):
        return None
    device = payload["jti"]
    return device if await get_failures(f"device:{device}") < MAX_FAILURES else None


def is_blocked(user: User, device: Optional[str]) -> bool:
    return device is None and user.is_locked()


async def record_failure(db: AsyncSession, user: User, device: Optional[str]) -> int:
    """
    Count a wrong password or code, for the device or else for the account.
    Output: failures so far. The caller commits, together with the audit entry.
    """
    if device:
        return await count_failure(f"device:{device}", LOCK_SECONDS)
    await check_and_handle_lockout(db, user, login_success=False)
    return user.failed_login_attempts


async def record_success(db: AsyncSession, user: User, device: Optional[str]) -> None:
    """
    Record a full sign-in. One on a known device doesn't end a lock that someone
    else caused, or they would get new guesses each time the admin signs in.
    """
    if device:
        user.last_login = datetime.now(timezone.utc)
    else:
        await check_and_handle_lockout(db, user, login_success=True)


# --- One-time codes ---

class CodeCheck(enum.Enum):
    OK = "ok"
    WRONG = "Invalid TOTP code"
    USED = "This code was already used. Wait for the next one."


async def check_code(user: User, code: str, purpose: str) -> CodeCheck:
    """
    Check a one-time code and use it up.
    Input: user, 6-digit code, what it is for ("sign-in" or "revoke")
    Security: A code that was seen or phished can't be used a second time. The
    one exception: a code given to revoke a device may revoke more of them while
    it is valid, so removing several devices doesn't take minutes.
    """
    secret = get_decrypted_mfa_secret(user)
    step = matching_totp_step(secret, code) if secret else None
    if step is None:
        return CodeCheck.WRONG
    if not await claim_totp_step(str(user.id), step, purpose, reusable=purpose == "revoke"):
        return CodeCheck.USED
    return CodeCheck.OK


async def too_many_revoke_attempts(user_id: UUID) -> bool:
    """
    Count an attempt to confirm a revocation. Call before checking the code.
    Security: Without it, a stolen session could try all codes.
    """
    return await count_failure(f"revoke:{user_id}", LOCK_SECONDS) > MAX_FAILURES
