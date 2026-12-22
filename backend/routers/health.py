"""
Health Check Router
-------------------
Provides system and model readiness status.
"""

from fastapi import APIRouter
from datetime import datetime, timezone
from backend.schemas.api_schemas import HealthResponse
from backend.database.connection import db_manager
from src.module3_detection.threat_detection_engine import ThreatDetectionEngine

router = APIRouter(prefix="/api/v1", tags=["Health & Status"])

# Cached global engine instance
_engine_instance = None

def get_engine() -> ThreatDetectionEngine:
    global _engine_instance
    if _engine_instance is None:
        _engine_instance = ThreatDetectionEngine(models_dir="ml/models")
    return _engine_instance

@router.get(
    "/health",
    response_model=HealthResponse,
    summary="Service Health and Model Readiness",
    description="Returns the operational health of the API and status of the loaded XGBoost model artifact and database connectivity."
)
async def check_health():
    engine = get_engine()
    return HealthResponse(
        status="healthy",
        model_version=engine.model_version,
        model_type=type(engine.model).__name__,
        supported_classes=engine.class_names,
        supported_features_count=len(engine.feature_names),
        database_connected=db_manager.is_connected(),
        timestamp=datetime.now(timezone.utc).isoformat()
    )
