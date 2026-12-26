"""
Audit Logging Service — Tamper-evident, hash-chained event logging.

Security features (from NFR10/NFR11):
- Every entry is signed with HMAC-SHA256
- Hash chain: each entry includes the hash of the previous entry
- Append-only: service never issues UPDATE or DELETE on audit_logs
- Writers take turns, so entries saved at the same time stay in one chain
- An entry is saved in the same transaction as the change it describes
- Verification function detects altered entries and entries missing from the chain
- Signed checkpoints outside the database (audit_checkpoint.py) cover the rest:
  deleted newest entries, an emptied table and an old copy of the database
- Severity-based alerting for critical security events
"""

import hashlib
import json
from datetime import datetime, timezone
from typing import Optional, Dict, Any, List, Sequence, Tuple, TYPE_CHECKING
from uuid import UUID

from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, desc, text

from config.security_config import settings
from src.models.audit_log import AuditLog, AuditSeverity
from src.utils.crypto import compute_hmac, verify_hmac

if TYPE_CHECKING:
    from src.services.audit_checkpoint import Checkpoint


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


def _signed_content(entry: AuditLog) -> Dict[str, Any]:
    """The fields of a stored entry that its signature covers."""
    return dict(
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


def export_line(entry: AuditLog) -> bytes:
    """
    One entry as a line of the exported log. A checkpoint holds the SHA-256 of
    these lines, so this format must never change for existing entries.
    """
    content = json.loads(_serialize_entry(**_signed_content(entry)))
    return json.dumps({**content, "hash": entry.entry_hash}, sort_keys=True).encode() + b"\n"


class ChainScan:
    """
    Reads the audit log from the start, entry by entry, and collects problems.
    A finished scan can go on later with entries that were added since.

    Reasons:
    - invalid_hmac:        the entry was changed after it was written
    - missing_entry:       entries before this one were deleted
    - broken_chain:        the entry is linked to a different one than its neighbour
    - checkpoint_mismatch: the entries up to here differ from a signed checkpoint
    - missing_newest:      a signed checkpoint covers more entries than there are
    """

    def __init__(self, checkpoints: Sequence["Checkpoint"] = ()):
        self.size = 0  # entries read so far
        self.last_sequence = 0
        self.last_line: Optional[bytes] = None
        self.digest = hashlib.sha256()
        self.problems: List[Dict[str, Any]] = []
        self._previous_hash = "GENESIS"
        self._keys = settings.audit_hmac_keys
        self._checkpoints = {c.size: c for c in checkpoints}
        # Entries that were there before the first checkpoint
        self._baseline_size = checkpoints[0].size if checkpoints else 0
        self._baseline_sequence = 0

    def _signature_ok(self, entry: AuditLog) -> bool:
        content = _serialize_entry(**_signed_content(entry))
        for i, key in enumerate(self._keys):
            if verify_hmac(content, entry.entry_hash, key):
                # Once a newer key was used, the older ones are no longer valid
                self._keys = self._keys[i:]
                return True
        return False

    def add(self, entry: AuditLog) -> None:
        """Check the next entry."""
        number = entry.sequence_number
        # Numbers are given out without gaps, so a gap means deleted entries
        if number != self.last_sequence + 1:
            self.problems.append({
                "sequence_number": number,
                "reason": "missing_entry",
                "expected_sequence_number": self.last_sequence + 1,
            })
        elif entry.previous_hash != self._previous_hash:
            self.problems.append({
                "sequence_number": number,
                "reason": "broken_chain",
                "expected_previous_hash": self._previous_hash,
                "actual_previous_hash": entry.previous_hash,
            })
        if not self._signature_ok(entry):
            self.problems.append({"sequence_number": number, "reason": "invalid_hmac"})

        self.last_line = export_line(entry)
        self.digest.update(self.last_line)
        self.size += 1
        self.last_sequence = number
        self._previous_hash = entry.entry_hash
        if self.size <= self._baseline_size:
            self._baseline_sequence = number

        checkpoint = self._checkpoints.get(self.size)
        if checkpoint and checkpoint.sha256 != self.digest.hexdigest():
            self.problems.append({
                "sequence_number": number,
                "reason": "checkpoint_mismatch",
                "checkpoint_time": checkpoint.time,
            })
            # Every later checkpoint would differ too. The first one says when.
            self._checkpoints = {}

    def expect(self, checkpoint: "Checkpoint") -> None:
        """Also compare with this checkpoint when going on."""
        if checkpoint.size >= self.size:
            self._checkpoints = {checkpoint.size: checkpoint}

    def finish(self) -> None:
        """Check for entries that a checkpoint covers but the log doesn't have."""
        newest = max(self._checkpoints, default=0)
        if newest > self.size:
            self.problems.append({
                "sequence_number": self.last_sequence,
                "reason": "missing_newest",
                "expected_entries": newest,
                "checkpoint_time": self._checkpoints[newest].time,
            })

    def new_problems(self) -> List[Dict[str, Any]]:
        """
        Problems that are not explained by the state the log was already in when
        checkpoints started. That state is recorded and can't change unseen.
        """
        return [
            p for p in self.problems
            if p["reason"] in ("checkpoint_mismatch", "missing_newest")
            or p["sequence_number"] > self._baseline_sequence
        ]


async def get_entries_after(db: AsyncSession, sequence_number: int) -> Sequence[AuditLog]:
    """The next entries in order, in portions that don't hold up other requests."""
    result = await db.execute(
        select(AuditLog)
        .where(AuditLog.sequence_number > sequence_number)
        .order_by(AuditLog.sequence_number)
        .limit(200)
    )
    return result.scalars().all()


async def scan_chain(db: AsyncSession, scan: ChainScan) -> ChainScan:
    """Read all entries that the scan hasn't seen yet."""
    while entries := await get_entries_after(db, scan.last_sequence):
        for entry in entries:
            scan.add(entry)
    scan.finish()
    return scan


async def verify_audit_chain(
    db: AsyncSession, checkpoints: Sequence["Checkpoint"] = ()
) -> Dict[str, Any]:
    """
    Verify the integrity of the entire audit log chain.
    Input: database session, checkpoints that were saved outside the database
    Output: dict with verification results and any problems (see ChainScan)
    Security: Detects modified, inserted and deleted entries (NFR11). Deleted
    newest entries are only visible through the checkpoints.
    """
    scan = await scan_chain(db, ChainScan(checkpoints))
    return {
        "valid": not scan.problems,
        "total_entries": scan.size,
        "tampered_entries": scan.problems,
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
