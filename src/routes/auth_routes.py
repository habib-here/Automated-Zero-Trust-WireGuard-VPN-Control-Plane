"""
Authentication Routes — Login, MFA verification, token refresh, logout.

Security features:
- Two-step login: password check -> MFA verification
- MFA is required: an account without it must set it up before it gets a session
- Rate limiting on login endpoint (5/minute per IP)
- Account lockout after 5 failed attempts
- Token blacklisting on logout
- Generic error messages — no username enumeration
- All auth events logged to audit trail
- httpOnly + Secure + SameSite=strict cookies (design §5.2 / §7 — XSS mitigation)
  Tokens are locked in cookies inaccessible to JavaScript; browser sends them
  automatically on same-origin requests.  Bearer header still accepted for
  API clients and automated tests (see auth_middleware.py).
"""

from datetime import timedelta
from typing import List, Optional, NoReturn
from uuid import UUID
from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from slowapi import Limiter
from slowapi.util import get_remote_address
from sqlalchemy.ext.asyncio import AsyncSession

from src.models.database import get_db
from src.services.auth_service import (
    get_user_by_username,
    create_access_token,
    create_refresh_token,
    decode_token,
    get_user_by_id,
    create_mfa_setup_token,
    start_mfa_setup,
    create_user,
    list_users,
)
from src.services.redis_service import blacklist_token, count_failure
from src.services.sign_in_guard import (
    CodeCheck,
    check_code,
    is_blocked,
    known_device,
    record_failure,
    record_success,
    remember_device,
)
from src.services.audit_service import create_audit_log
from src.middleware.auth_middleware import get_current_user, require_super_admin

from src.controllers.schemas import (
    LoginRequest,
    MFAVerifyRequest,
    TokenResponse,
    MFAPendingResponse,
    RefreshRequest,
    UserCreateRequest,
    UserResponse,
    MFASetupRequiredResponse,
    MFASetupRequest,
    MFASetupConfirmRequest,
    MFASetupResponse,
    MessageResponse,
)
from src.utils.crypto import verify_password
from src.utils.validators import validate_username, validate_password_strength
from src.models.audit_log import AuditSeverity
from src.models.user import User
from config.security_config import settings

router = APIRouter(prefix="/api/v1/auth", tags=["Authentication"])

# httpOnly cookie is NOT sent over plain HTTP in production.
# In development (APP_ENV != "production") secure=False so local Docker works.
_COOKIE_SECURE: bool = settings.app_env == "production"


def _set_auth_cookies(response: Response, access_token: str, refresh_token: str) -> None:
    """
    Attach JWT tokens as httpOnly, SameSite=strict cookies to the response.

    Security properties (design §5.2 / §7):
    - httponly=True   → JavaScript cannot read the cookie (blocks XSS token theft)
    - samesite=strict → Cookie not sent on cross-site requests (blocks CSRF)
    - secure=True     → Cookie only sent over HTTPS (production only)
    - path="/"        → Cookie scoped to the entire app
    """
    response.set_cookie(
        key="access_token",
        value=access_token,
        httponly=True,
        secure=_COOKIE_SECURE,
        samesite="strict",
        max_age=settings.jwt_access_token_expire_minutes * 60,
        path="/",
    )
    response.set_cookie(
        key="refresh_token",
        value=refresh_token,
        httponly=True,
        secure=_COOKIE_SECURE,
        samesite="strict",
        max_age=settings.jwt_refresh_token_expire_minutes * 60,
        path="/",
    )


def _clear_auth_cookies(response: Response) -> None:
    """Remove auth cookies on logout."""
    response.delete_cookie(key="access_token", path="/", samesite="strict")
    response.delete_cookie(key="refresh_token", path="/", samesite="strict")


def _issue_session(response: Response, user: User) -> TokenResponse:
    """
    Issue access + refresh tokens and set them as cookies.
    Security: Call only after a correct one-time code (or from a refresh token
    that came from one). The mfa claim is what protected routes check.
    """
    access_token = create_access_token(
        data={"sub": str(user.id), "role": user.role, "mfa": True}
    )
    refresh_token = create_refresh_token(data={"sub": str(user.id), "mfa": True})

    # Lock tokens into httpOnly cookies — XSS cannot steal what JS cannot read
    _set_auth_cookies(response, access_token, refresh_token)

    return TokenResponse(
        access_token=access_token,
        refresh_token=refresh_token,
        expires_in=settings.jwt_access_token_expire_minutes * 60,
    )


async def _user_from_setup_token(db: AsyncSession, setup_token: str) -> User:
    """Return the user a setup token belongs to, if they still need MFA setup."""
    payload = decode_token(setup_token)
    if payload is None or payload.get("type") != "mfa_setup":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired setup token. Please log in again.",
        )

    # Lock the row, so a second setup request can't replace a secret that is
    # being confirmed right now
    user = await get_user_by_id(db, UUID(payload["sub"]), for_update=True)
    if user is None or not user.is_active:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User not found")
    if user.mfa_enabled:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="MFA is already enabled. Please log in again.",
        )
    return user


# Route-level rate limiter — uses the same key function as the app limiter
# Counted in Redis, so all workers and servers share the limits
limiter = Limiter(key_func=get_remote_address, storage_uri=settings.redis_url)


async def _refuse_locked(db: AsyncSession, user: User, client_ip: str) -> NoReturn:
    """Record a sign-in attempt on a locked account and refuse it."""
    await create_audit_log(
        db, action="auth.login_locked",
        description=f"Login attempt on locked account '{user.username}'",
        severity=AuditSeverity.WARNING,
        actor_id=user.id, actor_username=user.username, actor_ip=client_ip,
    )
    await db.commit()
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="Account is temporarily locked. Try again later.",
    )


@router.post(
    "/login",
    response_model=MFAPendingResponse | MFASetupRequiredResponse,
    summary="Step 1: Authenticate with username and password",
)
@limiter.limit(settings.rate_limit_login)
async def login(
    request: Request,
    body: LoginRequest,
    db: AsyncSession = Depends(get_db),
):
    """
    Authenticate an administrator with username and password.
    If MFA is enabled, returns a temporary token for the MFA step.
    If MFA is not set up yet, returns a temporary token for the setup step.
    A session is only issued after a correct one-time code.

    Security: Generic "Invalid credentials" message prevents username enumeration.
    """
    client_ip = request.client.host if request.client else "unknown"

    # Fetch user — same generic error for wrong username or password
    user = await get_user_by_username(db, body.username)

    if user is None:
        await create_audit_log(
            db, action="auth.login_failed",
            description=f"Login attempt for non-existent user '{body.username}'",
            severity=AuditSeverity.WARNING,
            actor_ip=client_ip,
            context={"username": body.username},
        )
        await db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials",
        )

    # Check account lockout. It doesn't apply to devices the user signed in on.
    device = await known_device(request, user)
    if is_blocked(user, device):
        await _refuse_locked(db, user, client_ip)

    # Verify password
    if not verify_password(body.password, user.password_hash):
        failures = await record_failure(db, user, device)
        await create_audit_log(
            db, action="auth.login_failed",
            description=f"Invalid password for user '{user.username}'",
            severity=AuditSeverity.WARNING,
            actor_id=user.id, actor_username=user.username, actor_ip=client_ip,
            context={"failed_attempts": failures, "known_device": device is not None},
        )
        await db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials",
        )

    # Many guesses sent at once are all checked before the first ones are
    # counted, so a right password counts only if the account isn't locked by now
    await db.refresh(user)
    if is_blocked(user, device):
        await _refuse_locked(db, user, client_ip)

    # If MFA is enabled, return temporary token for step 2
    if user.mfa_enabled:
        mfa_token = create_access_token(
            data={"sub": str(user.id), "mfa_pending": True},
            expires_delta=timedelta(minutes=5),  # 5-minute window for MFA
        )
        return MFAPendingResponse(mfa_token=mfa_token)

    # No MFA yet — the user has to set it up before they get a session
    return MFASetupRequiredResponse(setup_token=create_mfa_setup_token(user.id))


@router.post(
    "/mfa/verify",
    response_model=TokenResponse,
    summary="Step 2: Verify TOTP code to complete login",
)
@limiter.limit(settings.rate_limit_mfa)
async def verify_mfa(
    request: Request,
    response: Response,
    body: MFAVerifyRequest,
    db: AsyncSession = Depends(get_db),
):
    """
    Complete the two-factor authentication by verifying the TOTP code.
    Input: temporary MFA token + 6-digit TOTP code
    Output: JWT access + refresh tokens

    Security: 3 attempts per password step, 5-minute window (NFR2). Wrong codes
    also count towards the account lock, and each code works once.
    """
    client_ip = request.client.host

    # Decode the temporary MFA token
    payload = decode_token(body.mfa_token)
    if payload is None or not payload.get("mfa_pending"):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired MFA token",
        )

    # Lock the row, so codes tried at the same time are checked one by one
    user = await get_user_by_id(db, UUID(payload["sub"]), for_update=True)

    if user is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User not found")

    device = await known_device(request, user)
    if is_blocked(user, device):
        await _refuse_locked(db, user, client_ip)

    # Check MFA attempt limit (3 attempts max)
    attempts = await count_failure(f"mfa:{payload['jti']}", 300)
    if attempts > 3:
        await create_audit_log(
            db, action="auth.mfa_lockout",
            description=f"MFA attempt limit exceeded for user '{user.username}'",
            severity=AuditSeverity.ALERT,
            actor_id=user.id, actor_username=user.username, actor_ip=client_ip,
        )
        await db.commit()
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many MFA attempts. Please log in again.",
        )

    # Verify TOTP code
    check = await check_code(user, body.totp_code, "sign-in")
    if check is not CodeCheck.OK:
        failures = None
        if check is CodeCheck.WRONG:  # a used code is a mistake, not a guess
            failures = await record_failure(db, user, device)
        await create_audit_log(
            db, action="auth.mfa_failed",
            description=(
                f"{'Used' if check is CodeCheck.USED else 'Invalid'} TOTP code "
                f"for user '{user.username}' (attempt {attempts}/3)"
            ),
            severity=AuditSeverity.WARNING,
            actor_id=user.id, actor_username=user.username, actor_ip=client_ip,
            context={"failed_attempts": failures, "known_device": device is not None},
        )
        await db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=check.value,
        )

    # MFA successful — issue tokens
    await record_success(db, user, device)

    await create_audit_log(
        db, action="auth.login_success",
        description=f"User '{user.username}' logged in with MFA",
        severity=AuditSeverity.INFO,
        actor_id=user.id, actor_username=user.username, actor_ip=client_ip,
    )
    await db.commit()

    remember_device(response, user)
    return _issue_session(response, user)


@router.post("/refresh", response_model=TokenResponse, summary="Refresh access token")
async def refresh_token(
    request: Request,
    response: Response,
    body: Optional[RefreshRequest] = None,
    db: AsyncSession = Depends(get_db),
):
    """
    Exchange a valid refresh token for a new access + refresh token pair.

    Token source priority (supports both browser and API clients):
      1. refresh_token httpOnly cookie  ← browser (sent automatically)
      2. refresh_token field in request body  ← API clients / tests

    Security: Validates refresh token type and expiry. Issues fresh cookies.
    """
    # 1. Try cookie (browser path)
    rt = request.cookies.get("refresh_token")
    # 2. Fall back to request body (API client / test path)
    if not rt and body:
        rt = body.refresh_token
    if not rt:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="No refresh token provided",
        )

    payload = decode_token(rt)
    if payload is None or payload.get("type") != "refresh" or not payload.get("mfa"):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired refresh token",
        )

    user = await get_user_by_id(db, UUID(payload["sub"]))
    if user is None or not user.is_active:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User not found")

    return _issue_session(response, user)


@router.post("/logout", response_model=MessageResponse, summary="Logout and blacklist token")
async def logout(request: Request, response: Response, user=Depends(get_current_user)):
    """
    Logout — blacklists the current access token in Redis and clears auth cookies.
    Security: Prevents token replay after logout; cookies are evicted from browser.
    """
    token = request.state.token
    await blacklist_token(token, expires_in_seconds=settings.jwt_access_token_expire_minutes * 60)
    # Evict cookies so the browser can no longer send them
    _clear_auth_cookies(response)
    return MessageResponse(message="Successfully logged out")


@router.post(
    "/register",
    response_model=UserResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Register a new admin (super_admin only)",
)
@limiter.limit(settings.rate_limit_register)
async def register_user(
    request: Request,
    body: UserCreateRequest,
    db: AsyncSession = Depends(get_db),
    user=Depends(require_super_admin),
):
    """
    Create a new administrator account.
    Security: Only super_admins can create new users (least privilege).
    """
    # Validate username format
    if not validate_username(body.username):
        raise HTTPException(status_code=400, detail="Invalid username format")

    # Validate password strength
    pw_error = validate_password_strength(body.password)
    if pw_error:
        raise HTTPException(status_code=400, detail=pw_error)

    # Check for existing username
    existing = await get_user_by_username(db, body.username)
    if existing:
        raise HTTPException(status_code=409, detail="Username already exists")

    new_user = await create_user(db, body.username, body.email, body.password, body.role)

    await create_audit_log(
        db, action="user.created",
        description=f"New user '{body.username}' created with role '{body.role}'",
        severity=AuditSeverity.INFO,
        actor_id=user.id, actor_username=user.username,
        actor_ip=request.client.host,
        context={"new_user_id": str(new_user.id), "role": body.role},
    )
    await db.commit()

    return new_user


@router.post(
    "/mfa/setup",
    response_model=MFASetupResponse,
    summary="Start MFA setup during login",
)
@limiter.limit(settings.rate_limit_mfa)
async def begin_mfa_setup(
    request: Request,
    body: MFASetupRequest,
    db: AsyncSession = Depends(get_db),
):
    """
    Generate an MFA secret and QR code for a user who has none yet.
    Input: setup token from login

    Security: Secret is encrypted before storage. MFA turns on only after
    /mfa/setup/confirm, so calling this again just gives a new QR code.
    """
    user = await _user_from_setup_token(db, body.setup_token)
    result = await start_mfa_setup(db, user)
    return MFASetupResponse(secret=result["secret"], qr_code=result["qr_code"])


@router.post(
    "/mfa/setup/confirm",
    response_model=TokenResponse,
    summary="Finish MFA setup and complete login",
)
@limiter.limit(settings.rate_limit_mfa)
async def finish_mfa_setup(
    request: Request,
    response: Response,
    body: MFASetupConfirmRequest,
    db: AsyncSession = Depends(get_db),
):
    """
    Turn MFA on with the first code from the authenticator app.
    Input: setup token from login + 6-digit TOTP code
    Output: JWT access + refresh tokens

    Security: A wrong code leaves MFA off, so the user can try again.
    """
    user = await _user_from_setup_token(db, body.setup_token)
    client_ip = request.client.host if request.client else "unknown"

    if await check_code(user, body.totp_code, "sign-in") is not CodeCheck.OK:
        await create_audit_log(
            db, action="auth.mfa_failed",
            description=f"Invalid TOTP code during MFA setup for user '{user.username}'",
            severity=AuditSeverity.WARNING,
            actor_id=user.id, actor_username=user.username, actor_ip=client_ip,
        )
        await db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid TOTP code",
        )

    user.mfa_enabled = True
    await record_success(db, user, await known_device(request, user))
    await create_audit_log(
        db, action="auth.mfa_enabled",
        description=f"User '{user.username}' set up MFA and logged in",
        severity=AuditSeverity.INFO,
        actor_id=user.id, actor_username=user.username, actor_ip=client_ip,
    )
    await db.commit()

    remember_device(response, user)
    return _issue_session(response, user)


@router.get(
    "/users",
    response_model=List[UserResponse],
    summary="List all users (super_admin only)",
)
async def list_all_users(
    db: AsyncSession = Depends(get_db),
    user=Depends(require_super_admin),
):
    """
    Return all user accounts. Excludes password hashes and MFA secrets.
    Security: Restricted to super_admin role — least-privilege access.
    """
    users = await list_users(db)
    return users
