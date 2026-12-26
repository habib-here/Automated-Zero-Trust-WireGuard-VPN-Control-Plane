"""
Audit Logging Service — Tamper-evident, hash-chained event logging.

Security features (from NFR10/NFR11):
- Every entry is signed with HMAC-SHA256
- Hash chain: each entry includes the hash of the previous entry
- Append-only: service never issues UPDATE or DELETE on audit_logs
- Writers take turns, so entries saved at the same time stay in one chain
- An entry is saved in the same transaction as the change it describes
- Verification function detects altered entries and entries missing from the chain
- Severity-based alerting for critical security events
"""

import json
from datetime import datetime, timezone
from typing import Optional, Dict, Any, List, Tuple
from uuid import UUID

from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, desc, text

from src.models.audit_log import AuditLog, AuditSeverity
from src.utils.crypto import compute_hmac, verify_hmac


# Number of the PostgreSQL advisory lock that guards the end of the chain.
# Any fixed number works, as long as every process uses the same one.
AUDIT_CHAIN_LOCK = 0x41554449  # "AUDI"


async def _lock_chain_end(db: AsyncSession) -> Tuple[int, str]:
    """
    Wait for our turn to extend the chain.
    Output: sequence number and hash of the last entry (0 and "GENESIS" if none)

    Security: PostgreSQL holds the lock until this transaction ends, so no other
    worker, process or server can link a second entry to the same one.
    """
    await db.execute(
        text("SELECT pg_advisory_xact_lock(:key)"), {"key": AUDIT_CHAIN_LOCK}
    )
    result = await db.execute(
        select(AuditLog.sequence_number, AuditLog.entry_hash)
        .order_by(desc(AuditLog.sequence_number))
        .limit(1)
    )
    last = result.first()
    return (last.sequence_number, last.entry_hash) if last else (0, "GENESIS")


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
    Add a tamper-evident audit log entry to the current transaction.
    Input: event details (action, description, actor info, context)
    Output: created AuditLog entry
    Security: Entry is HMAC-signed and hash-chained to the previous entry.

    The caller commits, so the change and its entry are saved together or not
    at all. Never catch and ignore an error from here. Call this last, right
    before the commit: other writers wait from here until the transaction ends.
    """
    # Send the caller's own changes first. If they have to wait for another
    # transaction's row, that must happen before we hold the chain lock.
    await db.flush()

    last_seq, previous_hash = await _lock_chain_end(db)
    seq = last_seq + 1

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
    await db.flush()
    return log_entry


async def verify_audit_chain(db: AsyncSession) -> Dict[str, Any]:
    """
    Verify the integrity of the entire audit log chain.
    Output: dict with verification results and any tampered entries
    Security: Detects modified, inserted and deleted entries (NFR11).

    Reasons:
    - invalid_hmac:  the entry was changed after it was written
    - missing_entry: entries before this one were deleted
    - broken_chain:  the entry is linked to a different one than the one before it

    Deleting the newest entries can't be seen from the table alone, because
    nothing after them points back. Compare total_entries with an earlier value.
    """
    result = await db.execute(
        select(AuditLog).order_by(AuditLog.sequence_number)
    )
    entries = result.scalars().all()

    if not entries:
        return {"valid": True, "total_entries": 0, "tampered_entries": []}

    tampered = []
    expected_previous_hash = "GENESIS"
    expected_sequence = 1

    for entry in entries:
        # Numbers are given out without gaps, so a gap means deleted entries
        if entry.sequence_number != expected_sequence:
            tampered.append({
                "sequence_number": entry.sequence_number,
                "reason": "missing_entry",
                "expected_sequence_number": expected_sequence,
            })
        # Check chain link
        elif entry.previous_hash != expected_previous_hash:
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
        expected_sequence = entry.sequence_number + 1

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
