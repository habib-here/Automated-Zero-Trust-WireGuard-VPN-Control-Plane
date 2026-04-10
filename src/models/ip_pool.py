"""
IP Pool Model — Deterministic IPAM for WireGuard subnet management.

Security features:
- Row-level locking during allocation prevents race conditions (NFR5)
- Unique constraint on ip_address prevents duplicate assignments
- Tracks allocation history for audit compliance
- Released IPs are recycled safely with cooldown period

The IPAM service uses SELECT ... FOR UPDATE to lock rows during allocation,
guaranteeing no two peers ever receive the same IP address.
"""

import uuid
from datetime import datetime, timezone
from sqlalchemy import Column, String, Boolean, DateTime, ForeignKey
from sqlalchemy.dialects.postgresql import UUID
from src.models.database import Base


class IPAllocation(Base):
    """
    Represents a single IP address in the VPN subnet pool.
    Pre-populated on startup with all usable IPs in the configured subnet.
    """
    __tablename__ = "ip_pool"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)

    # The IP address (e.g., "10.10.0.2")
    ip_address = Column(String(15), unique=True, nullable=False, index=True)

    # Allocation status
    is_allocated = Column(Boolean, default=False, nullable=False, index=True)

    # Which peer holds this IP (NULL if free)
    allocated_to_peer_id = Column(
        UUID(as_uuid=True),
        ForeignKey("peers.id"),
        nullable=True,
    )

    # Timestamps for audit trail
    allocated_at = Column(DateTime(timezone=True), nullable=True)
    released_at = Column(DateTime(timezone=True), nullable=True)

    # Cooldown — prevents immediate reuse of released IPs
    available_after = Column(DateTime(timezone=True), nullable=True)

    def __repr__(self):
        status = "allocated" if self.is_allocated else "free"
        return f"<IPAllocation(ip={self.ip_address}, {status})>"
