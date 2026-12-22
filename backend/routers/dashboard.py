"""
Dashboard Overview Router
-------------------------
Exposes aggregated statistics for the React frontend:
- GET /api/v1/dashboard/stats
"""

from fastapi import APIRouter
from backend.database.incident_service import IncidentService
from src.common.logger import get_logger

logger = get_logger("DashboardAPI")

router = APIRouter(tags=["Dashboard"])

@router.get(
    "/api/v1/dashboard/stats",
    summary="Get Aggregated Dashboard Statistics",
    description="Returns live counts, threat distribution, severity breakdown, and attack timeline from MongoDB."
)
async def get_dashboard_statistics():
    stats = IncidentService.get_dashboard_stats()
    return stats

