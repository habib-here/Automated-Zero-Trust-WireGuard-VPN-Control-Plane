"""
Audit Log Model — Tamper-proof, append-only security event log.

Security features (from A2 NFR10/NFR11):
- Append-only: No UPDATE or DELETE operations allowed at application level
- Each entry is signed with HMAC-SHA256 for tamper detection
- Previous entry's hash is chained (blockchain-style) for integrity
- Severity levels trigger alerts for critical events
- Stores actor identity, action, and full context for forensic analysis

The database should also enforce append-only via a trigger or
restricted permissions on the audit_logs table.
"""

import uuid
from datetime import datetime, timezone
from sqlalchemy import Column, String, DateTime, Text, Integer
from sqlalchemy.dialects.postgresql import UUID, JSONB
import enum
from src.models.database import Base


class AuditSeverity(str, enum.Enum):
    """Severity levels for audit events."""
    INFO = "info"
    WARNING = "warning"
    CRITICAL = "critical"
    ALERT = "alert"


class AuditLog(Base):
    """
    Immutable audit log entry.
    Each record is cryptographically signed and hash-chained.
    """
    __tablename__ = "audit_logs"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)

    # Sequential ordering — helps detect deleted entries
    sequence_number = Column(Integer, autoincrement=True, unique=True, nullable=False)

    # What happened
    action = Column(String(128), nullable=False, index=True)  # e.g., "peer.created"
    severity = Column(String(16), nullable=False, default=AuditSeverity.INFO)
    description = Column(Text, nullable=False)

    # Who did it
    actor_id = Column(UUID(as_uuid=True), nullable=True)  # NULL for system events
    actor_username = Column(String(64), nullable=True)
    actor_ip = Column(String(45), nullable=True)  # IPv4 or IPv6

    # Context — structured metadata about the event
    context = Column(JSONB, nullable=True)  # e.g., {"peer_id": "...", "old_status": "...", "new_status": "..."}

    # Tamper detection — HMAC signature of this entry
    entry_hash = Column(String(64), nullable=False)

    # Hash chain — hash of the previous entry (blockchain-style integrity)
    previous_hash = Column(String(64), nullable=False, default="GENESIS")

    # Timestamp — server-side, not client-provided
    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
        index=True,
    )

    def __repr__(self):
        return f"<AuditLog(seq={self.sequence_number}, action={self.action}, severity={self.severity})>"
