"""
User Model — Administrator accounts for the VPN Control Plane.

Security features:
- Passwords stored as bcrypt hashes (never plaintext)
- MFA secret encrypted at rest using Fernet
- Account lockout after failed login attempts
- Role-based access control (RBAC) via role field
- Tracks failed login attempts and lockout timestamps
"""

import uuid
from datetime import datetime, timezone
from sqlalchemy import Column, String, Boolean, Integer, DateTime, Text
from sqlalchemy.dialects.postgresql import UUID
from src.models.database import Base


class User(Base):
    """
    Administrator user model.
    Only admins interact with the control plane — no end-user accounts.
    """
    __tablename__ = "users"

    # Primary key — UUID prevents enumeration attacks
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)

    # Authentication fields
    username = Column(String(64), unique=True, nullable=False, index=True)
    email = Column(String(255), unique=True, nullable=False)
    password_hash = Column(String(255), nullable=False)  # bcrypt hash

    # MFA — TOTP secret encrypted at rest
    mfa_secret_encrypted = Column(Text, nullable=True)
    mfa_enabled = Column(Boolean, default=False, nullable=False)

    # RBAC — Roles: 'super_admin', 'admin', 'viewer'
    role = Column(String(32), nullable=False, default="viewer")

    # Account security
    is_active = Column(Boolean, default=True, nullable=False)
    failed_login_attempts = Column(Integer, default=0, nullable=False)
    locked_until = Column(DateTime(timezone=True), nullable=True)
    last_login = Column(DateTime(timezone=True), nullable=True)

    # Metadata
    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    updated_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        nullable=False,
    )

    def is_locked(self) -> bool:
        """
        Check if account is currently locked due to failed login attempts.
        Returns False if lock period has expired.
        """
        if self.locked_until is None:
            return False
        return datetime.now(timezone.utc) < self.locked_until

    def __repr__(self):
        return f"<User(username={self.username}, role={self.role})>"
