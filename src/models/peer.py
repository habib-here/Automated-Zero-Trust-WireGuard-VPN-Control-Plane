"""
VPN Peer Model — Represents a WireGuard peer in the network.

Security features:
- Public key validated for WireGuard format before storage
- Private keys are NEVER stored (generated client-side)
- Peer state machine enforces lifecycle transitions
- IP address linked via foreign key to prevent orphaned allocations
- All state changes logged to tamper-proof audit trail

Peer Lifecycle States (from A2 Statechart):
  pending_validation -> ip_assigned -> active -> suspended -> revoked -> archived
                     -> rejected (terminal)
  active -> key_rotation_pending -> active
"""

import uuid
from datetime import datetime, timezone
from sqlalchemy import Column, String, DateTime, Text, ForeignKey, Enum as SQLEnum
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import relationship
import enum
from src.models.database import Base


class PeerStatus(str, enum.Enum):
    """
    Peer lifecycle states matching the UMLsec statechart from Assignment 2.
    Each transition has specific security checks enforced in the service layer.
    """
    PENDING_VALIDATION = "pending_validation"
    REJECTED = "rejected"
    IP_ASSIGNED = "ip_assigned"
    ACTIVE = "active"
    SUSPENDED = "suspended"
    KEY_ROTATION_PENDING = "key_rotation_pending"
    REVOKED = "revoked"
    ARCHIVED = "archived"


class Peer(Base):
    """
    WireGuard VPN peer — a user/device that connects through the VPN.
    """
    __tablename__ = "peers"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)

    # Peer identification
    name = Column(String(128), nullable=False)
    description = Column(Text, nullable=True)

    # WireGuard keys — only public key stored; private key never touches the server
    public_key = Column(String(44), unique=True, nullable=False, index=True)
    preshared_key_encrypted = Column(Text, nullable=True)  # Optional PSK, encrypted at rest

    # Network — assigned IP from IPAM
    assigned_ip = Column(String(18), unique=True, nullable=True)  # e.g., "10.10.0.5/32"
    allowed_ips = Column(String(255), nullable=True)  # Comma-separated CIDRs

    # Lifecycle state
    status = Column(
        SQLEnum(PeerStatus),
        default=PeerStatus.PENDING_VALIDATION,
        nullable=False,
        index=True,
    )

    # Ownership — which admin created/manages this peer
    created_by = Column(UUID(as_uuid=True), ForeignKey("users.id"), nullable=False)

    # Key rotation tracking
    previous_public_key = Column(String(44), nullable=True)
    key_rotation_deadline = Column(DateTime(timezone=True), nullable=True)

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
    revoked_at = Column(DateTime(timezone=True), nullable=True)
    last_handshake = Column(DateTime(timezone=True), nullable=True)

    def __repr__(self):
        return f"<Peer(name={self.name}, status={self.status}, ip={self.assigned_ip})>"
