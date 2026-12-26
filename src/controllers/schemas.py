"""
Pydantic Schemas — Request/response validation models.

Security features:
- Server-side validation for all API inputs
- Strict types prevent type confusion attacks
- Field constraints enforce business rules
- Sensitive fields excluded from responses (password hashes, etc.)
"""

from datetime import datetime
from typing import Optional, List, Dict, Any
from uuid import UUID
from pydantic import BaseModel, Field, EmailStr, field_validator
import re


# --- Auth Schemas ---

class LoginRequest(BaseModel):
    """Login step 1: username + password."""
    username: str = Field(..., min_length=3, max_length=64)
    password: str = Field(..., min_length=8)

    @field_validator("username")
    @classmethod
    def validate_username_format(cls, v):
        if not re.match(r'^[a-zA-Z0-9_]+$', v):
            raise ValueError("Username must be alphanumeric with underscores only")
        return v


class MFAVerifyRequest(BaseModel):
    """Login step 2: TOTP code verification."""
    mfa_token: str = Field(..., description="Temporary token from step 1")
    totp_code: str = Field(..., min_length=6, max_length=6)

    @field_validator("totp_code")
    @classmethod
    def validate_totp_format(cls, v):
        if not v.isdigit():
            raise ValueError("TOTP code must be 6 digits")
        return v


class TokenResponse(BaseModel):
    """JWT token pair returned after successful authentication."""
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in: int = Field(description="Access token lifetime in seconds")


class MFAPendingResponse(BaseModel):
    """Returned after password verification when MFA is required."""
    mfa_required: bool = True
    mfa_token: str = Field(description="Temporary token for MFA step")
    message: str = "Please provide your TOTP code"


class MFASetupRequiredResponse(BaseModel):
    """Returned after password verification when the user has no MFA yet."""
    mfa_setup_required: bool = True
    setup_token: str = Field(description="Temporary token for the MFA setup step")
    message: str = "Set up an authenticator app to finish signing in"


class MFASetupRequest(BaseModel):
    """Start MFA setup during login."""
    setup_token: str = Field(..., description="Temporary token from login")


class RefreshRequest(BaseModel):
    """Token refresh request."""
    refresh_token: str


# --- User Schemas ---

class UserCreateRequest(BaseModel):
    """Create a new admin user."""
    username: str = Field(..., min_length=3, max_length=64)
    email: EmailStr
    password: str = Field(..., min_length=12)
    role: str = Field(default="viewer", pattern="^(super_admin|admin|viewer)$")


class UserResponse(BaseModel):
    """User data returned to clients — excludes sensitive fields."""
    id: UUID
    username: str
    email: str
    role: str
    mfa_enabled: bool
    is_active: bool
    last_login: Optional[datetime]
    created_at: datetime

    class Config:
        from_attributes = True


class MFASetupConfirmRequest(MFASetupRequest):
    """Finish MFA setup with the first code from the authenticator app."""
    totp_code: str = Field(..., pattern=r"^[0-9]{6}$")


class MFASetupResponse(BaseModel):
    """MFA setup data — shown once during initial configuration."""
    secret: str
    qr_code: str = Field(description="Base64-encoded QR code PNG")


# --- Peer Schemas ---

class PeerCreateRequest(BaseModel):
    """Create a new VPN peer."""
    name: str = Field(..., min_length=1, max_length=128)
    public_key: str = Field(..., min_length=44, max_length=44)
    description: Optional[str] = Field(None, max_length=500)
    preshared_key: Optional[str] = Field(None, max_length=44)

    @field_validator("name")
    @classmethod
    def validate_name(cls, v):
        if not re.match(r'^[a-zA-Z0-9 _\-]+$', v):
            raise ValueError("Peer name must be alphanumeric with spaces, hyphens, underscores")
        return v


class PeerResponse(BaseModel):
    """Peer data returned to clients."""
    id: UUID
    name: str
    public_key: str
    assigned_ip: Optional[str]
    status: str
    description: Optional[str]
    created_by: UUID
    created_at: datetime
    updated_at: datetime
    revoked_at: Optional[datetime]
    last_handshake: Optional[datetime]
    # NFR9: key rotation fields — populated only when status = key_rotation_pending
    previous_public_key: Optional[str] = None
    key_rotation_deadline: Optional[datetime] = None

    class Config:
        from_attributes = True


class PeerListResponse(BaseModel):
    """Paginated peer list."""
    peers: List[PeerResponse]
    total: int
    limit: int
    offset: int


# --- Audit Log Schemas ---

class AuditLogResponse(BaseModel):
    """Audit log entry returned to clients."""
    id: UUID
    sequence_number: int
    action: str
    severity: str
    description: str
    actor_username: Optional[str]
    actor_ip: Optional[str]
    context: Optional[Dict[str, Any]]
    created_at: datetime

    class Config:
        from_attributes = True


class AuditVerifyResponse(BaseModel):
    """Result of audit log integrity verification."""
    valid: bool
    total_entries: int
    tampered_entries: List[Dict[str, Any]]
    # Newest signed checkpoint: size, time and the public key to check it with
    checkpoint: Optional[Dict[str, Any]] = None


# --- IPAM Schemas ---

class IPPoolStatsResponse(BaseModel):
    """IP pool usage statistics."""
    total: int
    allocated: int
    available: int
    subnet: str


# --- Key Rotation Schemas (NFR9) ---

class KeyRotationRequest(BaseModel):
    """Initiate key rotation — provide the new public key."""
    new_public_key: str = Field(..., min_length=44, max_length=44,
                                description="New WireGuard public key (base64, 44 chars)")

    @field_validator("new_public_key")
    @classmethod
    def validate_key_format(cls, v):
        if not re.match(r'^[A-Za-z0-9+/]{43}=$', v):
            raise ValueError("Invalid WireGuard public key format")
        return v


class KeyRotationResponse(BaseModel):
    """Response after initiating key rotation."""
    peer_id: UUID
    peer_name: str
    status: str
    new_public_key: str
    previous_public_key: Optional[str]
    key_rotation_deadline: Optional[datetime] = Field(
        description="UTC timestamp — old key is evicted after this time"
    )
    grace_minutes: int
    message: str

    class Config:
        from_attributes = True


# --- Peer Revocation 2FA Guard ---

class RevokePeerRequest(BaseModel):
    """
    Revoke-peer confirmation body — enforces the 2FA guard from the peer statechart.

    Revoking a peer is irreversible: the IP is released and the key is removed from
    WireGuard immediately.  Requiring the actor's live TOTP code ensures:
      1. The session has not been silently hijacked (step-up authentication).
      2. A human is deliberately confirming a destructive action.
    The TOTP code is verified server-side and never stored or logged.
    """
    totp_code: str = Field(
        ..., min_length=6, max_length=6,
        description="Current 6-digit TOTP code from your authenticator app",
    )

    @field_validator("totp_code")
    @classmethod
    def validate_totp_digits(cls, v):
        if not v.isdigit():
            raise ValueError("TOTP code must be exactly 6 digits")
        return v


# --- Generic ---

class MessageResponse(BaseModel):
    """Generic message response."""
    message: str
    detail: Optional[str] = None
