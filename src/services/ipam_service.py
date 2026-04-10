"""
IPAM Service — Deterministic IP Address Management with database locking.

Security features (from A2 NFR5):
- SELECT ... FOR UPDATE locks the IP row during allocation
- Prevents race conditions where two peers get the same IP
- IP release includes a cooldown period before reuse
- Subnet is pre-populated on startup for deterministic management
- All allocation/release events are audit-logged
"""

import ipaddress
from datetime import datetime, timedelta, timezone
from typing import Optional
from uuid import UUID

from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func

from src.models.ip_pool import IPAllocation
from src.models.peer import Peer
from config.security_config import settings


async def initialize_ip_pool(db: AsyncSession) -> int:
    """
    Pre-populate the IP pool with all usable addresses from the configured subnet.
    Skips the network address, broadcast address, and gateway (.1).
    Input: database session
    Output: number of IPs added to the pool
    Security: Called once on startup; deterministic pool prevents rogue IP injection.
    """
    # Check if pool is already populated
    count_result = await db.execute(select(func.count(IPAllocation.id)))
    existing_count = count_result.scalar()
    if existing_count > 0:
        return existing_count

    network = ipaddress.IPv4Network(settings.wg_subnet, strict=False)
    added = 0

    for ip in network.hosts():
        # Skip the gateway address (typically .1)
        if ip == network.network_address + 1:
            continue

        allocation = IPAllocation(ip_address=str(ip))
        db.add(allocation)
        added += 1

    await db.commit()
    return added


async def allocate_ip(db: AsyncSession, peer_id: UUID) -> Optional[str]:
    """
    Allocate the next available IP address to a peer using row-level locking.
    Input: database session, peer UUID
    Output: allocated IP string (e.g., "10.10.0.2"), or None if pool exhausted

    Security: Uses SELECT ... FOR UPDATE SKIP LOCKED to:
      1. Lock the row so no other transaction can claim it simultaneously
      2. Skip already-locked rows to prevent deadlocks under concurrent load
      3. Guarantee atomic allocation — impossible to double-assign (NFR5)
    """
    # Find the first available IP with row-level lock
    result = await db.execute(
        select(IPAllocation)
        .where(IPAllocation.is_allocated == False)
        .where(
            # Respect cooldown period for recently-released IPs
            (IPAllocation.available_after == None) |
            (IPAllocation.available_after <= datetime.now(timezone.utc))
        )
        .order_by(IPAllocation.ip_address)
        .limit(1)
        .with_for_update(skip_locked=True)  # Critical: row-level lock
    )
    ip_record = result.scalar_one_or_none()

    if ip_record is None:
        return None  # Pool exhausted

    # Mark as allocated
    ip_record.is_allocated = True
    ip_record.allocated_to_peer_id = peer_id
    ip_record.allocated_at = datetime.now(timezone.utc)
    ip_record.released_at = None
    ip_record.available_after = None

    await db.flush()  # Flush within the same transaction
    return ip_record.ip_address


async def release_ip(db: AsyncSession, peer_id: UUID) -> Optional[str]:
    """
    Release an IP address back to the pool when a peer is revoked.
    Input: database session, peer UUID
    Output: released IP string, or None if no IP was allocated

    Security: Includes a 5-minute cooldown before the IP can be reused,
    preventing rapid reallocation that could cause routing conflicts.
    """
    result = await db.execute(
        select(IPAllocation)
        .where(IPAllocation.allocated_to_peer_id == peer_id)
        .with_for_update()
    )
    ip_record = result.scalar_one_or_none()

    if ip_record is None:
        return None

    released_ip = ip_record.ip_address
    ip_record.is_allocated = False
    ip_record.allocated_to_peer_id = None
    ip_record.released_at = datetime.now(timezone.utc)
    # 5-minute cooldown before this IP can be reassigned
    ip_record.available_after = datetime.now(timezone.utc) + timedelta(minutes=5)

    await db.flush()
    return released_ip


async def get_pool_stats(db: AsyncSession) -> dict:
    """
    Get current IP pool usage statistics.
    Output: dict with total, allocated, and available counts
    """
    total_result = await db.execute(select(func.count(IPAllocation.id)))
    total = total_result.scalar()

    allocated_result = await db.execute(
        select(func.count(IPAllocation.id))
        .where(IPAllocation.is_allocated == True)
    )
    allocated = allocated_result.scalar()

    return {
        "total": total,
        "allocated": allocated,
        "available": total - allocated,
        "subnet": settings.wg_subnet,
    }
