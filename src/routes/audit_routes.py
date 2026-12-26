"""
Audit Log Routes — Read-only access to tamper-evident security logs.

Security features:
- All endpoints require authentication
- Log verification requires admin role (computationally expensive)
- No endpoints for modifying or deleting logs (append-only enforced)
- Pagination to prevent memory exhaustion from large result sets
"""

from typing import Optional
from fastapi import APIRouter, Depends, Query
from sqlalchemy.ext.asyncio import AsyncSession

from src.models.database import get_db
from src.middleware.auth_middleware import require_viewer, require_admin
from src.services.audit_service import get_audit_logs, verify_audit_chain
from src.controllers.schemas import AuditLogResponse, AuditVerifyResponse

router = APIRouter(prefix="/api/v1/audit", tags=["Audit Logs"])


@router.get("/logs", response_model=list[AuditLogResponse], summary="List audit log entries")
async def list_audit_logs(
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    action: Optional[str] = Query(None, description="Filter by action type"),
    severity: Optional[str] = Query(None, description="Filter by severity"),
    db: AsyncSession = Depends(get_db),
    user=Depends(require_viewer),
):
    """
    Retrieve audit log entries with optional filtering and pagination.
    Security: Read-only access. No modification endpoints exist.
    """
    logs = await get_audit_logs(
        db, limit=limit, offset=offset,
        action_filter=action, severity_filter=severity,
    )
    return [AuditLogResponse.model_validate(log) for log in logs]


@router.get("/verify", response_model=AuditVerifyResponse, summary="Verify audit log integrity")
async def verify_audit_integrity(
    db: AsyncSession = Depends(get_db),
    user=Depends(require_admin),
):
    """
    Verify the integrity of the entire audit log chain.
    Checks HMAC signatures and hash chain continuity.
    Security: Detects tampered, deleted, or inserted entries (NFR11).
    """
    result = await verify_audit_chain(db)
    return result
