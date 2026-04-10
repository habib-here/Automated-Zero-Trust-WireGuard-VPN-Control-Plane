"""
WireGuard Status Routes — Read-only interface status and monitoring.

Security features:
- Requires authentication and admin role
- Public keys are truncated in responses to limit exposure
- No write operations — config changes go through peer management
"""

from fastapi import APIRouter, Depends

from src.middleware.auth_middleware import require_admin
from src.services.wireguard_service import get_wg_status

router = APIRouter(prefix="/api/v1/wireguard", tags=["WireGuard"])


@router.get("/status", summary="Get WireGuard interface status")
async def wireguard_status(user=Depends(require_admin)):
    """
    Get the current WireGuard interface status including connected peers.
    Security: Requires admin role. Public keys truncated in response.
    """
    return await get_wg_status()
