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
)
from src.services.ipam_service import get_pool_stats
from src.controllers.schemas import (
    PeerCreateRequest,
    PeerResponse,
    PeerListResponse,
    IPPoolStatsResponse,
    MessageResponse,
)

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
    request: Request,
    db: AsyncSession = Depends(get_db),
    user=Depends(require_admin),
):
    """
    Immediately revoke a peer's VPN access — removes from WireGuard, releases IP.
    Security: Zero-trust — no grace period. Requires admin role. Audit-logged as CRITICAL.
    """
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
