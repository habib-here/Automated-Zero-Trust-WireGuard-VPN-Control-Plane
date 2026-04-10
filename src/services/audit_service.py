"""
Audit Logging Service — Tamper-proof, hash-chained event logging.

Security features (from A2 NFR10/NFR11):
- Every entry is signed with HMAC-SHA256
- Hash chain: each entry includes the hash of the previous entry
- Append-only: service never issues UPDATE or DELETE on audit_logs
- Verification function detects any tampered or deleted entries
- Severity-based alerting for critical security events
"""

import json
from datetime import datetime, timezone
from typing import Optional, Dict, Any, List
from uuid import UUID

from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func, desc

from src.models.audit_log import AuditLog, AuditSeverity
from src.utils.crypto import compute_hmac, verify_hmac


async def get_last_log_entry(db: AsyncSession) -> Optional[AuditLog]:
    """
    Fetch the most recent audit log entry for hash chaining.
    Output: last AuditLog or None if no entries exist
    """
    result = await db.execute(
        select(AuditLog).order_by(desc(AuditLog.sequence_number)).limit(1)
    )
    return result.scalar_one_or_none()


async def get_next_sequence_number(db: AsyncSession) -> int:
    """
    Get the next sequence number for a new log entry.
    Uses MAX + 1 to ensure monotonic ordering.
    """
    result = await db.execute(select(func.coalesce(func.max(AuditLog.sequence_number), 0)))
    return result.scalar() + 1


def _serialize_entry(
    sequence_number: int,
    action: str,
    severity: str,
    description: str,
    actor_id: Optional[str],
    actor_username: Optional[str],
    actor_ip: Optional[str],
    context: Optional[Dict],
    previous_hash: str,
    created_at: str,
) -> str:
    """
    Serialize a log entry into a deterministic string for HMAC signing.
    Input: all entry fields
    Output: canonical JSON string
    Security: Deterministic serialization ensures consistent hash computation.
    """
    data = {
        "seq": sequence_number,
        "action": action,
        "severity": severity,
        "description": description,
        "actor_id": actor_id,
        "actor_username": actor_username,
        "actor_ip": actor_ip,
        "context": context,
        "previous_hash": previous_hash,
        "created_at": created_at,
    }
    return json.dumps(data, sort_keys=True, default=str)


async def create_audit_log(
    db: AsyncSession,
    action: str,
    description: str,
    severity: str = AuditSeverity.INFO,
    actor_id: Optional[UUID] = None,
    actor_username: Optional[str] = None,
    actor_ip: Optional[str] = None,
    context: Optional[Dict[str, Any]] = None,
) -> AuditLog:
    """
    Create a new tamper-proof audit log entry.
    Input: event details (action, description, actor info, context)
    Output: created AuditLog entry
    Security: Entry is HMAC-signed and hash-chained to the previous entry.
    """
    # Get chain link — hash of the previous entry
    last_entry = await get_last_log_entry(db)
    previous_hash = last_entry.entry_hash if last_entry else "GENESIS"

    # Get next sequence number
    seq = await get_next_sequence_number(db)

    # Timestamp — server-generated, never client-provided
    now = datetime.now(timezone.utc)

    # Serialize and sign
    serialized = _serialize_entry(
        sequence_number=seq,
        action=action,
        severity=severity,
        description=description,
        actor_id=str(actor_id) if actor_id else None,
        actor_username=actor_username,
        actor_ip=actor_ip,
        context=context,
        previous_hash=previous_hash,
        created_at=now.isoformat(),
    )
    entry_hash = compute_hmac(serialized)

    # Create the log entry
    log_entry = AuditLog(
        sequence_number=seq,
        action=action,
        severity=severity,
        description=description,
        actor_id=actor_id,
        actor_username=actor_username,
        actor_ip=actor_ip,
        context=context,
        entry_hash=entry_hash,
        previous_hash=previous_hash,
        created_at=now,
    )
    db.add(log_entry)
    await db.commit()
    await db.refresh(log_entry)
    return log_entry


async def verify_audit_chain(db: AsyncSession) -> Dict[str, Any]:
    """
    Verify the integrity of the entire audit log chain.
    Output: dict with verification results and any tampered entries
    Security: Detects deleted, modified, or inserted entries (NFR11).
    """
    result = await db.execute(
        select(AuditLog).order_by(AuditLog.sequence_number)
    )
    entries = result.scalars().all()

    if not entries:
        return {"valid": True, "total_entries": 0, "tampered_entries": []}

    tampered = []
    expected_previous_hash = "GENESIS"

    for entry in entries:
        # Check chain link
        if entry.previous_hash != expected_previous_hash:
            tampered.append({
                "sequence_number": entry.sequence_number,
                "reason": "broken_chain",
                "expected_previous_hash": expected_previous_hash,
                "actual_previous_hash": entry.previous_hash,
            })

        # Re-compute and verify HMAC
        serialized = _serialize_entry(
            sequence_number=entry.sequence_number,
            action=entry.action,
            severity=entry.severity,
            description=entry.description,
            actor_id=str(entry.actor_id) if entry.actor_id else None,
            actor_username=entry.actor_username,
            actor_ip=entry.actor_ip,
            context=entry.context,
            previous_hash=entry.previous_hash,
            created_at=entry.created_at.isoformat(),
        )
        if not verify_hmac(serialized, entry.entry_hash):
            tampered.append({
                "sequence_number": entry.sequence_number,
                "reason": "invalid_hmac",
            })

        expected_previous_hash = entry.entry_hash

    return {
        "valid": len(tampered) == 0,
        "total_entries": len(entries),
        "tampered_entries": tampered,
    }


async def get_audit_logs(
    db: AsyncSession,
    limit: int = 50,
    offset: int = 0,
    action_filter: Optional[str] = None,
    severity_filter: Optional[str] = None,
) -> List[AuditLog]:
    """
    Retrieve audit log entries with optional filtering.
    Input: pagination params, optional action/severity filters
    Output: list of AuditLog entries
    Security: Read-only access, no modification of entries.
    """
    query = select(AuditLog).order_by(desc(AuditLog.created_at))
    if action_filter:
        query = query.where(AuditLog.action.ilike(f"%{action_filter}%"))
    if severity_filter:
        query = query.where(AuditLog.severity == severity_filter)
    query = query.offset(offset).limit(limit)
    result = await db.execute(query)
    return result.scalars().all()
