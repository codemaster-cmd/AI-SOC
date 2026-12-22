"""
Intelligent Risk Score Router
-----------------------------
Exposes RESTful endpoints for:
- Calculating composite incident risk scores and priority tiers (/api/v1/risk/calculate)
- Inspecting formula, normalization rules, and tier thresholds (/api/v1/risk/config)
- Evaluating the risk score for a persisted MongoDB incident (/api/v1/risk/incident/{incident_id})
"""

from typing import Dict, Any, Optional
from fastapi import APIRouter, HTTPException, Path, status
from pydantic import BaseModel, Field

from services.risk_scoring import (
    IntelligentRiskEngine,
    RiskAssessmentResult,
    get_risk_engine,
    DEFAULT_TIER_THRESHOLDS
)
from services.business_impact import get_bia_analyzer
from backend.database.incident_service import IncidentService
from backend.schemas.api_schemas import RiskAssessmentSchema
from src.common.logger import get_logger

logger = get_logger("RiskAPI")

router = APIRouter(prefix="/api/v1/risk", tags=["Intelligent Risk Score"])

class RiskCalculateRequest(BaseModel):
    incident_id: Optional[str] = Field(default="INC-RISK-01", description="Incident identifier")
    technical_severity: Any = Field(..., examples=["HIGH"], description="Severity string ('CRITICAL', 'HIGH', etc.), CVSS score (0-10), or numeric (0-100)")
    asset_criticality: Any = Field(..., examples=[95.0], description="Asset criticality (1-10 or 0-100)")
    business_value: Any = Field(..., examples=[90.0], description="Business value or service importance (1-10 or 0-100)")
    exploit_probability: Any = Field(..., examples=[0.95], description="Attack or exploit probability (0.0-1.0 fraction or 0-100 percentage)")
    asset_name: Optional[str] = Field(default=None, examples=["Primary Payment Database"])
    custom_weights: Optional[Dict[str, float]] = Field(default=None, description="Optional custom weights for T, A, B, E")
    custom_thresholds: Optional[Dict[str, float]] = Field(default=None, description="Optional custom tier cutoff thresholds")

@router.post(
    "/calculate",
    response_model=RiskAssessmentSchema,
    status_code=status.HTTP_200_OK,
    summary="Calculate Incident Risk Score & Priority Tier",
    description="Computes Risk = (T + A + B + E) / 4 with inputs normalized to 0-100, and assigns priority tiers P1 to P4."
)
async def calculate_risk_score(request: RiskCalculateRequest):
    engine = get_risk_engine()
    result = engine.calculate_risk(
        technical_severity=request.technical_severity,
        asset_criticality=request.asset_criticality,
        business_value=request.business_value,
        exploit_probability=request.exploit_probability,
        incident_id=request.incident_id or "INC-RISK-01",
        asset_name=request.asset_name,
        custom_weights=request.custom_weights,
        custom_thresholds=request.custom_thresholds
    )
    return result

@router.get(
    "/config",
    status_code=status.HTTP_200_OK,
    summary="Get Risk Score Engine Configuration",
    description="Returns default mathematical formulas, priority tier thresholds, and architectural separation notes."
)
async def get_risk_config():
    engine = get_risk_engine()
    return {
        "is_academic_prototype": True,
        "formula": "Risk = (T + A + B + E) / 4",
        "weighted_formula": "Risk = (w_T*T + w_A*A + w_B*B + w_E*E) / sum(w)",
        "default_weights": engine.default_weights,
        "tier_thresholds": engine.tier_thresholds,
        "priority_tiers": {
            "P1 Critical": "Score >= 80.0 (Immediate < 15 min containment SLA)",
            "P2 High": "Score in [60.0, 80.0) (Accelerated < 1 hr investigation SLA)",
            "P3 Medium": "Score in [40.0, 60.0) (Standard < 4 hr triage SLA)",
            "P4 Low": "Score < 40.0 (Routine < 24 hr review / archival SLA)"
        },
        "component_definitions": {
            "T": "Technical Severity (0-100) derived from threat classification, CVSS, or qualitative rating",
            "A": "Asset Criticality (0-100) representing organizational criticality of affected node",
            "B": "Business Value (0-100) representing operational importance of services hosted",
            "E": "Exploit Probability (0-100) derived from ML attack probability scaled to percentage"
        },
        "separation_of_concerns": {
            "risk_score_role": "Answers: 'How serious is this incident?' (Triage & Prioritization)",
            "decision_score_role": "Answers: 'Which response provides the best balance between security and business disruption?' (Mitigation Strategy Selection)"
        },
        "disclaimer": (
            "ACADEMIC PROTOTYPE NOTICE: The Intelligent Risk Score is an educational triage heuristic. "
            "It is distinct from the Response Decision Score."
        )
    }

@router.get(
    "/incident/{incident_id}",
    response_model=RiskAssessmentSchema,
    status_code=status.HTTP_200_OK,
    summary="Get Risk Assessment for Persisted Incident",
    description="Dynamically evaluates or retrieves the Intelligent Risk Score dossier for a specific MongoDB incident."
)
async def get_incident_risk(
    incident_id: str = Path(..., description="Unique incident identifier in MongoDB")
):
    incident = IncidentService.get_incident_by_id(incident_id)
    if incident is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Incident with ID '{incident_id}' not found in MongoDB."
        )

    # Resolve asset
    bia_analyzer = get_bia_analyzer()
    dst_ip = incident.get("destination_ip") or "10.0.0.1"
    asset = bia_analyzer.get_asset_by_ip(dst_ip) or bia_analyzer.get_fallback_asset(dst_ip)

    # Derive components
    engine = get_risk_engine()
    result = engine.calculate_risk(
        technical_severity=incident.get("severity") or "MEDIUM",
        asset_criticality=asset.asset_criticality,
        business_value=asset.service_importance,
        exploit_probability=incident.get("attack_probability", 0.5),
        incident_id=incident_id,
        asset_name=asset.asset_name
    )
    return result
