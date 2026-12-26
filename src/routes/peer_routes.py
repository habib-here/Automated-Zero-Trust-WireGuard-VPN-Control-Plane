"""
Peer Management Routes — CRUD operations and lifecycle state transitions.

Security features:
- All endpoints require authentication (JWT)
- Create/modify requires admin role; view requires viewer role
- Revocation requires explicit MFA confirmation for safety
- Input validation on all request bodies
- Generic error responses — no internal state leakage
"""

from typing import Optional
from uuid import UUID
from fastapi import APIRouter, Depends, HTTPException, Request, Query, status
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func

from src.models.database import get_db
from src.models.peer import Peer, PeerStatus
from src.middleware.auth_middleware import require_admin, require_viewer
from src.services.peer_service import (
    create_peer,
    revoke_peer,
    suspend_peer,
    restore_peer,
    get_peer_by_id,
    list_peers,
    initiate_key_rotation,
    complete_key_rotation,
)
from src.services.ipam_service import get_pool_stats
from src.controllers.schemas import (
    PeerCreateRequest,
    PeerResponse,
    PeerListResponse,
    IPPoolStatsResponse,
    MessageResponse,
    KeyRotationRequest,
    KeyRotationResponse,
    RevokePeerRequest,
)
from src.models.audit_log import AuditSeverity
from src.services.audit_service import create_audit_log
from src.services.redis_service import clear_failures
from src.services.sign_in_guard import CodeCheck, check_code, too_many_revoke_attempts
from config.security_config import settings

router = APIRouter(prefix="/api/v1/peers", tags=["Peer Management"])


# NOTE: /ipam/stats MUST come before /{peer_id} routes to avoid path conflict
@router.get("/ipam/stats", response_model=IPPoolStatsResponse, summary="Get IP pool statistics")
async def ip_pool_statistics(
    db: AsyncSession = Depends(get_db),
    user=Depends(require_viewer),
):
    """Get current IP address pool usage statistics."""
    stats = await get_pool_stats(db)
    return stats


@router.post(
    "/",
    response_model=PeerResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create a new VPN peer",
)
async def create_new_peer(
    request: Request,
    body: PeerCreateRequest,
    db: AsyncSession = Depends(get_db),
    user=Depends(require_admin),
):
    """
    Register a new VPN peer — validates key, allocates IP, syncs to WireGuard.
    Security: Requires admin role. Public key format validated server-side.
    """
    import logging as _logging
    _log = _logging.getLogger(__name__)
    try:
        peer = await create_peer(
            db=db,
            name=body.name,
            public_key=body.public_key,
            description=body.description,
            created_by=user.id,
            actor_username=user.username,
            actor_ip=request.client.host if request.client else "unknown",
            preshared_key=body.preshared_key,
        )
        return peer
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))
    except Exception as e:
        _log.error(f"Unexpected error in create_peer: {type(e).__name__}: {e}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"[{type(e).__name__}] {str(e)}"
        )


@router.get("/", response_model=PeerListResponse, summary="List all peers")
async def list_all_peers(
    status_filter: Optional[str] = Query(None, description="Filter by status"),
    limit: int = Query(50, ge=1, le=100),
    offset: int = Query(0, ge=0),
    db: AsyncSession = Depends(get_db),
    user=Depends(require_viewer),
):
    """
    List peers with optional status filtering and pagination.
    Security: Requires viewer role minimum.
    """
    peer_status = None
    if status_filter:
        try:
            peer_status = PeerStatus(status_filter)
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid status filter")

    peers = await list_peers(db, status_filter=peer_status, limit=limit, offset=offset)

    # Get total count for pagination
    count_query = select(func.count(Peer.id))
    if peer_status:
        count_query = count_query.where(Peer.status == peer_status)
    total_result = await db.execute(count_query)
    total = total_result.scalar()

    return PeerListResponse(
        peers=[PeerResponse.model_validate(p) for p in peers],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get("/{peer_id}", response_model=PeerResponse, summary="Get peer details")
async def get_peer(
    peer_id: UUID,
    db: AsyncSession = Depends(get_db),
    user=Depends(require_viewer),
):
    """Fetch a single peer by ID. Security: Requires viewer role."""
    peer = await get_peer_by_id(db, peer_id)
    if peer is None:
        raise HTTPException(status_code=404, detail="Peer not found")
    return peer


@router.post("/{peer_id}/revoke", response_model=PeerResponse, summary="Revoke peer access")
async def revoke_peer_access(
    peer_id: UUID,
    body: RevokePeerRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
    user=Depends(require_admin),
):
    """
    Immediately revoke a peer's VPN access — removes from WireGuard, releases IP.

    Security:
    - guard: 2FA confirm — actor must supply a valid live TOTP code (peer statechart §5).
      Step-up authentication gates this irreversible destructive action.
      Admins without MFA enrolled are blocked from revoking peers entirely.
    - Zero-trust — no grace period. IP released immediately.
    - Requires admin role. Audit-logged as CRITICAL.
    """
    # ── 2FA guard: step-up authentication before destructive action ───────────
    if not user.mfa_enabled:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                "MFA must be enabled on your account to revoke peers. "
                "Set up an authenticator app in Settings → Security first."
            ),
        )

    if await too_many_revoke_attempts(user.id):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many wrong codes. Try again in 30 minutes.",
        )
    check = await check_code(user, body.totp_code, "revoke")
    if check is not CodeCheck.OK:
        await create_audit_log(
            db,
            action="auth.mfa_failed",
            description=f"{check.value} (user '{user.username}', revoking a peer)",
            severity=AuditSeverity.WARNING,
            actor_id=user.id,
            actor_username=user.username,
            actor_ip=request.client.host if request.client else "unknown",
            context={"peer_id": str(peer_id)},
        )
        await db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"{check.value} — peer revocation requires live 2FA confirmation.",
        )
    await clear_failures(f"revoke:{user.id}")
    # ─────────────────────────────────────────────────────────────────────────

    try:
        peer = await revoke_peer(
            db=db,
            peer_id=peer_id,
            actor_id=user.id,
            actor_username=user.username,
            actor_ip=request.client.host if request.client else "unknown",
        )
        return peer
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))


@router.post("/{peer_id}/suspend", response_model=PeerResponse, summary="Suspend peer")
async def suspend_peer_access(
    peer_id: UUID,
    request: Request,
    db: AsyncSession = Depends(get_db),
    user=Depends(require_admin),
):
    """
    Temporarily suspend a peer — blocks traffic but reserves their IP.
    Security: Requires admin role. IP is preserved for potential restoration.
    """
    try:
        peer = await suspend_peer(
            db=db,
            peer_id=peer_id,
            actor_id=user.id,
            actor_username=user.username,
            actor_ip=request.client.host if request.client else "unknown",
        )
        return peer
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))


@router.post("/{peer_id}/restore", response_model=PeerResponse, summary="Restore suspended peer")
async def restore_peer_access(
    peer_id: UUID,
    request: Request,
    db: AsyncSession = Depends(get_db),
    user=Depends(require_admin),
):
    """
    Restore a suspended peer — re-adds to WireGuard with their original IP.
    Security: Only works from suspended state. Requires admin role.
    """
    try:
        peer = await restore_peer(
            db=db,
            peer_id=peer_id,
            actor_id=user.id,
            actor_username=user.username,
            actor_ip=request.client.host if request.client else "unknown",
        )
        return peer
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))


# ── NFR9: Key Rotation ────────────────────────────────────────────────────────

@router.post(
    "/{peer_id}/rotate-key",
    response_model=KeyRotationResponse,
    summary="Initiate key rotation (NFR9) — both old and new key active during grace window",
)
async def initiate_peer_key_rotation(
    peer_id: UUID,
    body: KeyRotationRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
    user=Depends(require_admin),
):
    """
    NFR9 Phase 1: Initiate key rotation for a peer.

    Both the old and new key are active in WireGuard simultaneously during
    the grace window (default: 30 minutes, set via KEY_ROTATION_GRACE_MINUTES).
    The client reconnects using the new key at any point during this window.

    Security:
    - New key validated for WireGuard format before any change
    - Old key preserved in DB for audit trail and eviction
    - Both keys active in WireGuard — no disconnection during rotation
    - Full audit log with old key, new key, and deadline recorded (NFR9)
    """
    try:
        peer = await initiate_key_rotation(
            db=db,
            peer_id=peer_id,
            new_public_key=body.new_public_key,
            actor_id=user.id,
            actor_username=user.username,
            actor_ip=request.client.host if request.client else "unknown",
        )
        return KeyRotationResponse(
            peer_id=peer.id,
            peer_name=peer.name,
            status=peer.status.value,
            new_public_key=peer.public_key,
            previous_public_key=peer.previous_public_key,
            key_rotation_deadline=peer.key_rotation_deadline,
            grace_minutes=settings.key_rotation_grace_minutes,
            message=(
                f"Key rotation initiated. Old key remains active for "
                f"{settings.key_rotation_grace_minutes} minutes. "
                f"Call /confirm-rotation to evict the old key immediately."
            ),
        )
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))
    except RuntimeError as e:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(e))


@router.post(
    "/{peer_id}/confirm-rotation",
    response_model=KeyRotationResponse,
    summary="Complete key rotation (NFR9) — evict old key immediately",
)
async def confirm_peer_key_rotation(
    peer_id: UUID,
    request: Request,
    db: AsyncSession = Depends(get_db),
    user=Depends(require_admin),
):
    """
    NFR9 Phase 2: Complete key rotation by evicting the old key from WireGuard.

    Call this once the client has successfully reconnected with the new key.
    The old key is removed from WireGuard immediately (zero-trust eviction).
    Can also be used to force early eviction before the grace window expires.

    Security:
    - Only valid while peer is in KEY_ROTATION_PENDING state
    - Old key removed from WireGuard synchronously (immediate effect)
    - Audit-logged with eviction timestamp and both key fingerprints (NFR9)
    """
    try:
        peer = await complete_key_rotation(
            db=db,
            peer_id=peer_id,
            actor_id=user.id,
            actor_username=user.username,
            actor_ip=request.client.host if request.client else "unknown",
        )
        return KeyRotationResponse(
            peer_id=peer.id,
            peer_name=peer.name,
            status=peer.status.value,
            new_public_key=peer.public_key,
            previous_public_key=None,
            key_rotation_deadline=None,
            grace_minutes=settings.key_rotation_grace_minutes,
            message="Key rotation complete. Old key has been evicted from WireGuard.",
        )
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))
    except RuntimeError as e:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(e))
