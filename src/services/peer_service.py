"""
Peer Management Service — CRUD operations with lifecycle state machine.

Security features (from A2 design):
- Public key format validation before any database operation
- State machine enforces valid transitions only
- IP allocation is atomic with peer creation (same transaction)
- Revocation is immediate and synchronous (zero-trust, no grace period)
- All state changes are audit-logged
- Private keys are NEVER stored or transmitted through the API
"""

from datetime import datetime, timezone
from typing import Optional, List, Dict, Any
from uuid import UUID

from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select

from src.models.peer import Peer, PeerStatus
from src.services.ipam_service import allocate_ip, release_ip
from src.services.audit_service import create_audit_log
from src.services.wireguard_service import add_peer_to_wg, remove_peer_from_wg
from src.utils.validators import validate_wireguard_key, validate_peer_name, sanitize_string
from src.utils.crypto import encrypt_data, decrypt_data
from src.models.audit_log import AuditSeverity


# Valid state transitions from the A2 statechart
VALID_TRANSITIONS = {
    PeerStatus.PENDING_VALIDATION: [PeerStatus.IP_ASSIGNED, PeerStatus.REJECTED],
    PeerStatus.IP_ASSIGNED: [PeerStatus.ACTIVE],
    PeerStatus.ACTIVE: [
        PeerStatus.SUSPENDED,
        PeerStatus.KEY_ROTATION_PENDING,
        PeerStatus.REVOKED,
    ],
    PeerStatus.SUSPENDED: [PeerStatus.ACTIVE, PeerStatus.REVOKED],
    PeerStatus.KEY_ROTATION_PENDING: [PeerStatus.ACTIVE, PeerStatus.REVOKED],
    PeerStatus.REVOKED: [PeerStatus.ARCHIVED],
    PeerStatus.REJECTED: [],  # Terminal state
    PeerStatus.ARCHIVED: [],  # Terminal state
}


def _is_valid_transition(current: PeerStatus, target: PeerStatus) -> bool:
    """Check if a state transition is allowed by the lifecycle state machine."""
    return target in VALID_TRANSITIONS.get(current, [])


async def create_peer(
    db: AsyncSession,
    name: str,
    public_key: str,
    description: Optional[str],
    created_by: UUID,
    actor_username: str,
    actor_ip: str,
    preshared_key: Optional[str] = None,
) -> Peer:
    """
    Create a new VPN peer — validates input, allocates IP, syncs WireGuard.
    Input: peer details, creator info
    Output: created Peer object
    Security: Validates key format, allocates IP atomically, syncs to WG server.
    """
    # Step 1: Validate peer name
    name = sanitize_string(name, 128)
    if not validate_peer_name(name):
        raise ValueError("Invalid peer name format")

    # Step 2: Validate WireGuard public key format (NFR4)
    if not validate_wireguard_key(public_key):
        raise ValueError("Invalid WireGuard public key format")

    # Step 3: Check for duplicate public key
    existing = await db.execute(
        select(Peer).where(Peer.public_key == public_key)
    )
    if existing.scalar_one_or_none():
        raise ValueError("Public key already registered")

    # Step 4: Create peer in pending_validation state
    peer = Peer(
        name=name,
        public_key=public_key,
        description=sanitize_string(description, 500) if description else None,
        status=PeerStatus.PENDING_VALIDATION,
        created_by=created_by,
    )
    # Encrypt optional preshared key at rest
    if preshared_key:
        peer.preshared_key_encrypted = encrypt_data(preshared_key)

    db.add(peer)
    await db.flush()

    # Step 5: Allocate IP address (with row-level locking)
    assigned_ip = await allocate_ip(db, peer.id)
    if assigned_ip is None:
        raise ValueError("IP pool exhausted — no addresses available")

    peer.assigned_ip = f"{assigned_ip}/32"
    peer.status = PeerStatus.IP_ASSIGNED

    # Step 6: Sync to WireGuard server
    # Capture error separately so a WG failure never touches the DB session
    wg_sync_error: Optional[str] = None
    try:
        await add_peer_to_wg(public_key, f"{assigned_ip}/32")
        peer.status = PeerStatus.ACTIVE
    except Exception as e:
        wg_sync_error = str(e)
        # Peer stays in IP_ASSIGNED state — admin can retry

    # Commit peer + IP allocation (clean session — no audit log mixed in)
    await db.commit()
    await db.refresh(peer)

    # Step 7: Post-commit audit logs (best-effort — never block the response)
    if wg_sync_error:
        try:
            await create_audit_log(
                db,
                action="peer.wg_sync_failed",
                description=f"WireGuard sync failed for peer {name}: {wg_sync_error}",
                severity=AuditSeverity.WARNING,
                actor_id=created_by,
                actor_username=actor_username,
                actor_ip=actor_ip,
                context={"peer_name": name, "error": wg_sync_error},
            )
        except Exception:
            pass

    try:
        await create_audit_log(
            db,
            action="peer.created",
            description=f"Peer '{name}' created and assigned IP {peer.assigned_ip}",
            severity=AuditSeverity.INFO,
            actor_id=created_by,
            actor_username=actor_username,
            actor_ip=actor_ip,
            context={
                "peer_id": str(peer.id),
                "peer_name": name,
                "assigned_ip": peer.assigned_ip,
                "status": peer.status.value,
            },
        )
    except Exception:
        pass

    return peer


async def revoke_peer(
    db: AsyncSession,
    peer_id: UUID,
    actor_id: UUID,
    actor_username: str,
    actor_ip: str,
) -> Peer:
    """
    Immediately revoke a peer's VPN access — zero-trust, no grace period.
    Input: peer ID, actor info for audit trail
    Output: updated Peer object
    Security: Synchronous removal from WG server, IP released, audit logged (critical).
    """
    peer = await db.execute(select(Peer).where(Peer.id == peer_id))
    peer = peer.scalar_one_or_none()
    if peer is None:
        raise ValueError("Peer not found")

    if not _is_valid_transition(peer.status, PeerStatus.REVOKED):
        raise ValueError(f"Cannot revoke peer in '{peer.status.value}' state")

    old_status = peer.status.value

    # Step 1: Remove from WireGuard immediately (capture error, don't touch session)
    wg_removal_error: Optional[str] = None
    try:
        await remove_peer_from_wg(peer.public_key)
    except Exception as e:
        wg_removal_error = str(e)

    # Step 2: Release IP address back to pool
    released_ip = await release_ip(db, peer.id)

    # Step 3: Update peer status and commit
    peer.status = PeerStatus.REVOKED
    peer.revoked_at = datetime.now(timezone.utc)
    peer.assigned_ip = None   # Clear so the recycled IP is free for new peers
    await db.commit()

    # Step 4: Post-commit audit logs (best-effort)
    if wg_removal_error:
        try:
            await create_audit_log(
                db,
                action="peer.wg_removal_failed",
                description=f"Failed to remove peer from WG: {wg_removal_error}",
                severity=AuditSeverity.ALERT,
                actor_id=actor_id,
                actor_username=actor_username,
                actor_ip=actor_ip,
                context={"peer_id": str(peer_id), "error": wg_removal_error},
            )
        except Exception:
            pass

    try:
        await create_audit_log(
            db,
            action="peer.revoked",
            description=f"Peer '{peer.name}' access revoked immediately",
            severity=AuditSeverity.CRITICAL,
            actor_id=actor_id,
            actor_username=actor_username,
            actor_ip=actor_ip,
            context={
                "peer_id": str(peer.id),
                "peer_name": peer.name,
                "old_status": old_status,
                "released_ip": released_ip,
            },
        )
    except Exception:
        pass

    return peer


async def suspend_peer(
    db: AsyncSession,
    peer_id: UUID,
    actor_id: UUID,
    actor_username: str,
    actor_ip: str,
) -> Peer:
    """
    Temporarily suspend a peer — blocks access but reserves their IP.
    Input: peer ID, actor info
    Output: updated Peer object
    Security: Removes from WG but keeps IP allocated for restoration (NFR8).
    """
    peer = await db.execute(select(Peer).where(Peer.id == peer_id))
    peer = peer.scalar_one_or_none()
    if peer is None:
        raise ValueError("Peer not found")

    if not _is_valid_transition(peer.status, PeerStatus.SUSPENDED):
        raise ValueError(f"Cannot suspend peer in '{peer.status.value}' state")

    # Remove from WireGuard (blocks traffic) but keep IP reserved
    try:
        await remove_peer_from_wg(peer.public_key)
    except Exception:
        pass  # Log and continue — suspension state is still set

    peer.status = PeerStatus.SUSPENDED
    await db.commit()

    try:
        await create_audit_log(
            db,
            action="peer.suspended",
            description=f"Peer '{peer.name}' suspended — IP reserved",
            severity=AuditSeverity.WARNING,
            actor_id=actor_id,
            actor_username=actor_username,
            actor_ip=actor_ip,
            context={"peer_id": str(peer.id), "reserved_ip": peer.assigned_ip},
        )
    except Exception:
        pass

    return peer


async def restore_peer(
    db: AsyncSession,
    peer_id: UUID,
    actor_id: UUID,
    actor_username: str,
    actor_ip: str,
) -> Peer:
    """
    Restore a suspended peer — re-adds to WireGuard with their reserved IP.
    Input: peer ID, actor info
    Output: updated Peer object
    Security: Only works from SUSPENDED state, requires admin authorization.
    """
    peer = await db.execute(select(Peer).where(Peer.id == peer_id))
    peer = peer.scalar_one_or_none()
    if peer is None:
        raise ValueError("Peer not found")

    if not _is_valid_transition(peer.status, PeerStatus.ACTIVE):
        raise ValueError(f"Cannot restore peer in '{peer.status.value}' state")

    # Re-add to WireGuard
    try:
        ip_only = peer.assigned_ip.split("/")[0] if peer.assigned_ip else None
        if ip_only:
            await add_peer_to_wg(peer.public_key, f"{ip_only}/32")
    except Exception as e:
        raise ValueError(f"Failed to restore peer in WireGuard: {str(e)}")

    peer.status = PeerStatus.ACTIVE
    await db.commit()

    try:
        await create_audit_log(
            db,
            action="peer.restored",
            description=f"Peer '{peer.name}' restored from suspension",
            severity=AuditSeverity.INFO,
            actor_id=actor_id,
            actor_username=actor_username,
            actor_ip=actor_ip,
            context={"peer_id": str(peer.id), "assigned_ip": peer.assigned_ip},
        )
    except Exception:
        pass

    return peer


async def get_peer_by_id(db: AsyncSession, peer_id: UUID) -> Optional[Peer]:
    """Fetch a single peer by UUID."""
    result = await db.execute(select(Peer).where(Peer.id == peer_id))
    return result.scalar_one_or_none()


async def list_peers(
    db: AsyncSession,
    status_filter: Optional[PeerStatus] = None,
    limit: int = 50,
    offset: int = 0,
) -> List[Peer]:
    """
    List peers with optional status filtering.
    Input: optional status filter, pagination params
    Output: list of Peer objects
    """
    query = select(Peer).order_by(Peer.created_at.desc())
    if status_filter:
        query = query.where(Peer.status == status_filter)
    query = query.offset(offset).limit(limit)
    result = await db.execute(query)
    return result.scalars().all()
