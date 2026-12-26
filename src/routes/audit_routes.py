"""
Audit Log Routes — Read-only access to tamper-evident security logs.

Security features:
- All endpoints require authentication
- Log verification requires admin role (computationally expensive)
- No endpoints for modifying or deleting logs (append-only enforced)
- Pagination to prevent memory exhaustion from large result sets
"""

from pathlib import Path
from typing import Optional
from fastapi import APIRouter, Depends, Query, Request, Response
from fastapi.responses import StreamingResponse
from sqlalchemy.ext.asyncio import AsyncSession

from config.security_config import settings
from src.models.database import async_session_factory, get_db
from src.middleware.auth_middleware import require_viewer, require_admin
from src.services.audit_checkpoint import public_key, read_checkpoints, signing_key
from src.services.audit_service import (
    create_audit_log,
    export_line,
    get_audit_logs,
    get_entries_after,
    verify_audit_chain,
)
from src.controllers.schemas import AuditLogResponse, AuditVerifyResponse

router = APIRouter(prefix="/api/v1/audit", tags=["Audit Logs"])


def _checkpoint_file() -> Path:
    return Path(settings.audit_checkpoint_file)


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
    Checks HMAC signatures, hash chain continuity and the signed checkpoints.
    Security: Detects tampered, deleted, or inserted entries (NFR11).
    """
    try:
        checkpoints = read_checkpoints(_checkpoint_file())
        damaged = []
    except ValueError as e:
        checkpoints = []
        damaged = [{"sequence_number": 0, "reason": "invalid_checkpoint", "detail": str(e)}]

    result = await verify_audit_chain(db, checkpoints)
    result["tampered_entries"] += damaged
    result["valid"] = not result["tampered_entries"]
    if checkpoints:
        result["checkpoint"] = {
            "size": checkpoints[-1].size,
            "time": checkpoints[-1].time,
            "public_key": public_key(signing_key(settings.audit_log_hmac_key)),
        }
    return result


@router.get("/checkpoints", summary="Download the signed checkpoints")
async def download_checkpoints(user=Depends(require_admin)):
    """
    Signed checkpoints, one JSON object per line. They hold no log content.
    Security: Keep a copy on another machine. It is what shows a change made by
    someone who controls this server.
    """
    path = _checkpoint_file()
    return Response(
        content=path.read_bytes() if path.exists() else b"",
        media_type="application/x-ndjson",
        headers={"Content-Disposition": 'attachment; filename="audit-checkpoints.jsonl"'},
    )


@router.get("/export", summary="Download the whole audit log")
async def export_audit_log(
    request: Request,
    db: AsyncSession = Depends(get_db),
    user=Depends(require_admin),
):
    """
    The whole log, one JSON object per line, to check offline with
    tools/verify_audit_log.py.
    Security: Admin only, and the download itself is recorded.
    """
    await create_audit_log(
        db,
        action="audit.exported",
        description=f"Audit log downloaded by '{user.username}'",
        actor_id=user.id,
        actor_username=user.username,
        actor_ip=request.client.host if request.client else "unknown",
    )
    await db.commit()

    async def lines():
        async with async_session_factory() as session:
            last = 0
            while entries := await get_entries_after(session, last):
                yield b"".join(export_line(e) for e in entries)
                last = entries[-1].sequence_number

    return StreamingResponse(
        lines(),
        media_type="application/x-ndjson",
        headers={"Content-Disposition": 'attachment; filename="audit-log.jsonl"'},
    )
