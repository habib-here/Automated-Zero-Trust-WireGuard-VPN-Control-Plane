"""
Authentication & Authorization Middleware — JWT verification and RBAC enforcement.

Security features:
- Extracts JWT from httpOnly cookie (primary — browser sessions, XSS threat model)
- Falls back to Authorization: Bearer header (API clients, tests, curl)
- Checks token blacklist in Redis (for logged-out tokens)
- Enforces role-based access control (super_admin > admin > viewer)
- Returns generic error messages — no information leakage
- Every request is authenticated independently (stateless, zero-trust)
"""

from typing import List, Optional
from uuid import UUID
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from sqlalchemy.ext.asyncio import AsyncSession

from src.models.database import get_db
from src.services.auth_service import decode_token, get_user_by_id
from src.services.redis_service import is_token_blacklisted

# Optional bearer extractor — auto_error=False so a missing header doesn't
# immediately 401; cookie-based auth is the primary path (design §5.2).
_bearer = HTTPBearer(auto_error=False)


async def get_current_user(
    request: Request,
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(_bearer),
    db: AsyncSession = Depends(get_db),
):
    """
    Dual-mode authentication: httpOnly cookie (browser) OR Authorization: Bearer (API).

    Priority:
      1. access_token httpOnly cookie  ← browser sessions (XSS-safe, design §5.2 / §7)
      2. Authorization: Bearer header  ← API clients, automated tests, curl

    Security checks (both modes):
      1. Token signature is valid
      2. Token is not expired
      3. Token type is 'access' and it was issued after a correct one-time code
      4. Token is not blacklisted (logged out)
      5. User exists and is active
      6. Account is not locked
    """
    # --- 1. Try httpOnly cookie (primary path — browser sessions) ---
    token: Optional[str] = request.cookies.get("access_token")

    # --- 2. Fall back to Authorization: Bearer header (API clients / tests) ---
    if not token and credentials:
        token = credentials.credentials

    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Not authenticated",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # Decode and verify JWT signature + expiration
    payload = decode_token(token)
    if payload is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired token",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # Must be a full access token. Only sign-ins that passed a one-time code
    # carry the mfa claim. The tokens issued after the password step don't.
    if payload.get("type") != "access" or not payload.get("mfa"):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token type",
        )

    # Check Redis blacklist (for logged-out tokens)
    token_blacklisted = await is_token_blacklisted(token)
    if token_blacklisted:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token has been revoked",
        )

    # Fetch user from database
    user_id = payload.get("sub")
    if not user_id:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token payload",
        )

    user = await get_user_by_id(db, UUID(user_id))
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User not found",
        )

    # Check account status
    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account is disabled",
        )

    if user.is_locked():
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account is temporarily locked",
        )

    # Attach user to request state for downstream use
    request.state.current_user = user
    request.state.token = token
    return user


def require_role(allowed_roles: List[str]):
    """
    Dependency factory: Restrict endpoint access to specific roles.
    Input: list of allowed role strings (e.g., ["super_admin", "admin"])
    Output: dependency function that checks user role

    Security: Enforces least privilege — viewers can't modify peers,
    only super_admins can manage other admins (NFR13).

    Role hierarchy: super_admin > admin > viewer
    """
    async def role_checker(
        request: Request,
        user=Depends(get_current_user),
    ):
        if user.role not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient permissions",
            )
        return user
    return role_checker


# Convenience dependencies for common role checks
require_super_admin = require_role(["super_admin"])
require_admin = require_role(["super_admin", "admin"])
require_viewer = require_role(["super_admin", "admin", "viewer"])
