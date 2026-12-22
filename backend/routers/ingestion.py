"""
Simulated Log Ingestion Router
------------------------------
Provides Start / Stop / Status / Single-Ingest controls for the demonstration
real-time log ingestion stream (no Kafka).
"""

from typing import Optional
from fastapi import APIRouter, HTTPException, status
from pydantic import BaseModel, Field

from services.log_ingestion import get_log_collector
from src.common.logger import get_logger

logger = get_logger("IngestionAPI")

router = APIRouter(prefix="/api/v1/ingestion", tags=["Simulated Log Ingestion"])


class IngestionStartRequest(BaseModel):
    interval_seconds: float = Field(
        default=5.0,
        ge=1.0,
        le=60.0,
        description="Interval in seconds between simulated log events (1.0 - 60.0s)"
    )


@router.get(
    "/status",
    status_code=status.HTTP_200_OK,
    summary="Get Simulated Log Stream Status",
    description="Returns whether the demonstration log ingestion stream is running, interval, processed count, and last event."
)
async def get_ingestion_status():
    collector = get_log_collector()
    return collector.status()


@router.post(
    "/start",
    status_code=status.HTTP_200_OK,
    summary="Start Simulated Log Ingestion Stream",
    description="Starts periodic ingestion of authentic sample telemetry through the live XGBoost detection and decision pipeline."
)
async def start_ingestion(payload: Optional[IngestionStartRequest] = None):
    collector = get_log_collector()
    interval = payload.interval_seconds if payload else 5.0
    try:
        state = collector.start(interval_seconds=interval)
        return {
            "message": f"Simulated log ingestion stream started (every {state['interval_seconds']}s).",
            **state
        }
    except Exception as e:
        logger.error(f"Failed to start simulated ingestion stream: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Could not start ingestion stream: {str(e)}"
        )


@router.post(
    "/stop",
    status_code=status.HTTP_200_OK,
    summary="Stop Simulated Log Ingestion Stream",
    description="Stops the background simulated log ingestion stream."
)
async def stop_ingestion():
    collector = get_log_collector()
    state = await collector.stop()
    return {
        "message": "Simulated log ingestion stream stopped.",
        **state
    }


@router.post(
    "/ingest-once",
    status_code=status.HTTP_200_OK,
    summary="Ingest Single Simulated Event",
    description="Synchronously feeds one simulated log event through the full AI-SOC analysis pipeline."
)
async def ingest_single_event():
    collector = get_log_collector()
    try:
        event_summary = await collector.ingest_once()
        return {
            "message": "Single simulated event processed through AI-SOC pipeline.",
            "event": event_summary,
            "status": collector.status()
        }
    except Exception as e:
        logger.error(f"Failed to ingest single simulated event: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Single event ingestion failed: {str(e)}"
        )
