"""
Audit Logs Router
-----------------
Exposes immutable audit trail query endpoints for compliance, governance, and SOC lifecycle inspection.
"""

from typing import List, Dict, Any, Optional
from fastapi import APIRouter, Query, Path, status
from backend.database.incident_service import IncidentService
from src.common.logger import get_logger

logger = get_logger("AuditAPI")

router = APIRouter(prefix="/api/v1/audit-logs", tags=["Audit Logs"])


@router.get(
    "",
    summary="List Immutable Audit Logs",
    description="Returns a paginated list of immutable security audit logs, filterable by incident_id, event_type, and actor."
)
async def list_audit_logs(
    incident_id: Optional[str] = Query(None, description="Filter audit logs by incident ID"),
    event_type: Optional[str] = Query(None, description="Filter audit logs by event type (e.g. INCIDENT_CREATED, ANALYST_APPROVAL)"),
    actor: Optional[str] = Query(None, description="Filter audit logs by actor"),
    limit: int = Query(100, ge=1, le=500, description="Max audit entries to retrieve"),
    skip: int = Query(0, ge=0, description="Offset for pagination")
):
    logs = IncidentService.get_audit_logs(
        limit=limit,
        skip=skip,
        incident_id=incident_id,
        event_type=event_type,
        actor=actor
    )
    return logs


@router.get(
    "/incident/{incident_id}",
    status_code=status.HTTP_200_OK,
    summary="Inspect Complete Incident Lifecycle",
    description="Retrieves all chronological audit log records for a single incident, from creation and ML prediction through simulation and analyst governance."
)
async def get_incident_lifecycle(
    incident_id: str = Path(..., description="Unique incident identifier")
):
    events = IncidentService.get_incident_lifecycle(incident_id)
    return {
        "incident_id": incident_id,
        "total_events": len(events),
        "lifecycle_events": events
    }
