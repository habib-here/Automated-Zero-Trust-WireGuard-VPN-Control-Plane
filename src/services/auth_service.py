"""
Authentication Service — JWT token management, MFA/TOTP, account lockout.

Security features (from the design sequence diagrams):
- JWT access tokens with 15-minute expiry (NFR3)
- Refresh tokens for session continuity without re-auth
- TOTP-based MFA using pyotp (NFR2: 5-min window, 3 attempts)
- Account lockout after 5 failed attempts for 30 minutes (NFR1)
- Token blacklisting on logout via Redis
- All auth events logged to tamper-evident audit trail
"""

import hmac
from datetime import datetime, timedelta, timezone
from typing import Optional, Dict, Any
from uuid import UUID, uuid4
import jwt
import pyotp
import qrcode
import qrcode.constants
import io
import base64

from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select

from config.security_config import settings
from src.models.user import User
from src.utils.crypto import (
    hash_password,
    verify_password,
    encrypt_data,
    decrypt_data,
)


# --- JWT Token Creation ---

def create_access_token(data: Dict[str, Any], expires_delta: Optional[timedelta] = None) -> str:
    """
    Create a signed JWT access token.
    Input: payload dict (sub, role, etc.), optional custom expiry
    Output: encoded JWT string
    Security: Short-lived (15 min default), signed with HS256.
    """
    to_encode = data.copy()
    expire = datetime.now(timezone.utc) + (
        expires_delta or timedelta(minutes=settings.jwt_access_token_expire_minutes)
    )
    to_encode.update({
        "exp": expire,
        "iat": datetime.now(timezone.utc),
        "jti": str(uuid4()),
        "type": "access",
    })
    return jwt.encode(to_encode, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)


def create_mfa_setup_token(user_id: UUID) -> str:
    """
    Create the short-lived token for a user who still has to set up MFA.
    Security: Has its own type, so it is refused everywhere except the
    /mfa/setup routes. 15 minutes leaves time to install an authenticator app.
    """
    now = datetime.now(timezone.utc)
    return jwt.encode(
        {
            "sub": str(user_id),
            "exp": now + timedelta(minutes=15),
            "iat": now,
            "jti": str(uuid4()),
            "type": "mfa_setup",
        },
        settings.jwt_secret_key,
        algorithm=settings.jwt_algorithm,
    )


def create_refresh_token(data: Dict[str, Any]) -> str:
    """
    Create a signed JWT refresh token.
    Input: payload dict
    Output: encoded JWT string
    Security: Longer-lived (24h), used only to get new access tokens.
    """
    to_encode = data.copy()
    expire = datetime.now(timezone.utc) + timedelta(
        minutes=settings.jwt_refresh_token_expire_minutes
    )
    to_encode.update({
        "exp": expire,
        "iat": datetime.now(timezone.utc),
        "jti": str(uuid4()),
        "type": "refresh",
    })
    return jwt.encode(to_encode, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)


def decode_token(token: str) -> Optional[Dict[str, Any]]:
    """
    Decode and verify a JWT token.
    Input: encoded JWT string
    Output: decoded payload dict, or None if invalid/expired
    Security: Verifies signature and expiration automatically.
    """
    try:
        payload = jwt.decode(
            token,
            settings.jwt_secret_key,
            algorithms=[settings.jwt_algorithm],
        )
        return payload
    except jwt.PyJWTError:
        return None


# --- MFA / TOTP ---

def generate_mfa_secret() -> str:
    """
    Generate a new TOTP secret for MFA setup.
    Output: base32-encoded secret string
    Security: Random secret unique per user.
    """
    return pyotp.random_base32()


def get_mfa_qr_code(secret: str, username: str) -> str:
    """
    Generate a QR code image for MFA setup (base64 encoded).
    Input: TOTP secret, username for label
    Output: base64-encoded PNG image
    Security: QR code shown once during setup, secret encrypted before storage.
    """
    totp = pyotp.TOTP(secret)
    provisioning_uri = totp.provisioning_uri(
        name=username,
        issuer_name=settings.mfa_issuer_name,
    )
    qr = qrcode.QRCode(
        version=1,
        error_correction=qrcode.constants.ERROR_CORRECT_L,
        box_size=10,
        border=4,
    )
    qr.add_data(provisioning_uri)
    qr.make(fit=True)
    img = qr.make_image(fill_color="black", back_color="white")
    buffer = io.BytesIO()
    img.save(buffer, format="PNG")
    return base64.b64encode(buffer.getvalue()).decode()


def matching_totp_step(secret: str, code: str) -> Optional[int]:
    """
    Find the 30-second step that a TOTP code belongs to.
    Input: base32 secret, 6-digit TOTP code
    Output: number of the step, or None if the code is wrong
    Security: Accepts the step before and after the current one, for clocks that
    differ. The caller has to make sure that each step is used only once.
    """
    totp = pyotp.TOTP(secret)
    now = int(datetime.now(timezone.utc).timestamp())
    for moment in (now, now - totp.interval, now + totp.interval):
        if hmac.compare_digest(totp.at(moment).encode(), code.encode()):
            return moment // totp.interval
    return None


def verify_totp(secret: str, code: str) -> bool:
    """
    Verify a TOTP code against the user's secret.
    Input: base32 secret, 6-digit TOTP code
    Output: True if valid within the current time window
    Security: One step before and after allows 30-second clock skew tolerance.
    """
    return matching_totp_step(secret, code) is not None


# --- Account Lockout ---

async def check_and_handle_lockout(
    db: AsyncSession,
    user: User,
    login_success: bool,
) -> None:
    """
    Handle failed login tracking and account lockout.
    Input: database session, user object, whether login succeeded
    The caller commits, together with the audit log entry.
    Security: Locks account for 30 minutes after 5 failed attempts (NFR1).
    """
    # Lock and re-read the row, so attempts made at the same time all count
    await db.flush()  # re-reading would drop changes that weren't sent yet
    await db.refresh(user, with_for_update={"key_share": True})

    if login_success:
        # Reset counter on successful login
        user.failed_login_attempts = 0
        user.locked_until = None
        user.last_login = datetime.now(timezone.utc)
    else:
        user.failed_login_attempts += 1
        if user.failed_login_attempts >= 5:
            user.locked_until = datetime.now(timezone.utc) + timedelta(minutes=30)


# --- User Lookup ---

async def list_users(db: AsyncSession, limit: int = 200, offset: int = 0):
    """
    List all users ordered by creation date descending.
    Input: db session, pagination params
    Output: list of User objects
    Security: Super-admin only (enforced at route level).
    """
    from typing import List as _List
    result = await db.execute(
        select(User).order_by(User.created_at.desc()).offset(offset).limit(limit)
    )
    return result.scalars().all()


async def get_user_by_username(db: AsyncSession, username: str) -> Optional[User]:
    """
    Fetch a user by username.
    Input: database session, username string
    Output: User object or None
    Security: Uses parameterized query — immune to SQL injection.
    """
    result = await db.execute(select(User).where(User.username == username))
    return result.scalar_one_or_none()


async def get_user_by_id(
    db: AsyncSession, user_id: UUID, for_update: bool = False
) -> Optional[User]:
    """
    Fetch a user by UUID.
    Input: database session, user UUID, whether to lock the row until commit
    Output: User object or None
    """
    query = select(User).where(User.id == user_id)
    if for_update:
        query = query.with_for_update()
    result = await db.execute(query)
    return result.scalar_one_or_none()


# --- User Registration ---

async def create_user(
    db: AsyncSession,
    username: str,
    email: str,
    password: str,
    role: str = "viewer",
) -> User:
    """
    Create a new administrator account.
    Input: db session, credentials, role
    Output: created User object
    The caller commits, together with the audit log entry.
    Security: Password is hashed with bcrypt before storage.
    """
    user = User(
        username=username,
        email=email,
        password_hash=hash_password(password),
        role=role,
    )
    db.add(user)
    await db.flush()
    return user


# --- MFA Setup ---

async def start_mfa_setup(db: AsyncSession, user: User) -> Dict[str, str]:
    """
    Start MFA setup — generates and stores a new secret and its QR code.
    Input: db session, user object
    Output: dict with secret and base64 QR code image
    Security: Secret is encrypted with Fernet before database storage. MFA stays
    off until a correct code is entered, so a failed scan can't lock the user out.
    Calling this again replaces the unconfirmed secret.
    """
    secret = generate_mfa_secret()
    user.mfa_secret_encrypted = encrypt_data(secret)
    await db.commit()
    qr_code = get_mfa_qr_code(secret, user.username)
    return {"secret": secret, "qr_code": qr_code}


def get_decrypted_mfa_secret(user: User) -> Optional[str]:
    """
    Decrypt a user's MFA secret for TOTP verification.
    Input: user object with encrypted MFA secret
    Output: plaintext base32 secret
    Security: Decryption happens in memory only, never logged.
    """
    if not user.mfa_secret_encrypted:
        return None
    return decrypt_data(user.mfa_secret_encrypted)
