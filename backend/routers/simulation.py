"""
AI Response Simulation & Decision Router
---------------------------------------
Exposes RESTful endpoints for:
- Simulating mitigation consequences and computing Decision Scores (/api/v1/simulation/simulate)
- Inspecting decision engine formulas, weights, and disruption factors (/api/v1/simulation/config)
- Evaluating simulation dossiers for persisted MongoDB incidents (/api/v1/simulation/incident/{incident_id})
"""

from typing import List, Dict, Any, Optional
from fastapi import APIRouter, HTTPException, Path, status
from pydantic import BaseModel, Field

from services.simulation_engine import (
    ResponseSimulationEngine,
    SimulationDossier,
    get_simulation_engine,
    DEFAULT_ACTION_DISRUPTION_FACTORS
)
from services.response_strategy import (
    ResponseStrategy,
    get_strategy_generator
)
from services.business_impact import (
    AssetMetadata,
    get_bia_analyzer
)
from backend.database.incident_service import IncidentService
from backend.schemas.api_schemas import SimulationDossierSchema
from src.common.logger import get_logger

logger = get_logger("SimulationAPI")

router = APIRouter(prefix="/api/v1/simulation", tags=["Response Simulation & Decision"])

class SimulationRequest(BaseModel):
    incident_id: Optional[str] = Field(default="EVT-SIM-01", description="Incident identifier")
    attack_type: str = Field(..., examples=["DoS"], description="Attack classification (e.g. DoS, PortScan, BruteForce, Botnet)")
    prediction: Optional[str] = Field(default="Malicious", description="'Malicious' or 'Benign'")
    source_ip: Optional[str] = Field(default="192.168.1.100", description="Adversary source IP")
    destination_ip: Optional[str] = Field(default="10.0.0.50", description="Target destination IP")
    destination_port: Optional[int] = Field(default=80, description="Target service port")
    asset_id: Optional[str] = Field(default=None, description="Optional target asset identifier from demo catalog")
    asset: Optional[AssetMetadata] = Field(default=None, description="Optional explicit asset metadata")
    candidate_strategies: Optional[List[ResponseStrategy]] = Field(
        default=None,
        description="Optional explicit candidate strategies to evaluate. Auto-generated if omitted."
    )
    w_se: Optional[float] = Field(default=None, ge=0.0, le=1.0, description="Custom weight for Security Effectiveness (default: 0.6)")
    w_bi: Optional[float] = Field(default=None, ge=0.0, le=1.0, description="Custom weight for Business Impact (default: 0.4)")
    apply_disruption_factor: bool = Field(default=True, description="Whether to scale BI by action disruption factor")

@router.post(
    "/simulate",
    response_model=SimulationDossierSchema,
    status_code=status.HTTP_200_OK,
    summary="Simulate Mitigation & Rank Decision Candidates",
    description=(
        "Evaluates candidate mitigation strategies, calculates Security Effectiveness (SE), "
        "evaluates Business Impact (BI), computes Decision Scores, and ranks all candidates "
        "to recommend the optimal response for SOC analyst review."
    )
)
async def simulate_and_rank_response(request: SimulationRequest):
    bia_analyzer = get_bia_analyzer()
    strat_generator = get_strategy_generator()
    sim_engine = get_simulation_engine()

    # 1. Resolve target asset
    target_asset = request.asset
    if target_asset is None and request.asset_id:
        target_asset = bia_analyzer.get_asset_by_id(request.asset_id)
    if target_asset is None and request.destination_ip:
        target_asset = bia_analyzer.get_asset_by_ip(request.destination_ip)
    if target_asset is None:
        target_asset = bia_analyzer.get_fallback_asset(request.destination_ip or "10.0.0.1")

    # 2. Resolve candidate strategies
    candidate_strats = request.candidate_strategies
    if not candidate_strats:
        incident_context = {
            "incident_id": request.incident_id,
            "attack_type": request.attack_type,
            "prediction": request.prediction or "Malicious",
            "source_ip": request.source_ip,
            "destination_ip": request.destination_ip,
            "destination_port": request.destination_port
        }
        candidate_strats = strat_generator.generate_candidate_strategies(
            incident=incident_context,
            asset=target_asset
        )

    if not candidate_strats:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="No candidate strategies could be generated or provided for evaluation."
        )

    # 3. Execute Simulation and Decision Ranking
    dossier = sim_engine.simulate_and_rank(
        incident={
            "incident_id": request.incident_id,
            "attack_type": request.attack_type,
            "prediction": request.prediction
        },
        asset=target_asset,
        candidate_strategies=candidate_strats,
        w_se=request.w_se,
        w_bi=request.w_bi,
        apply_disruption_factor=request.apply_disruption_factor
    )

    logger.info(
        f"[SIMULATION API] Incident: {request.incident_id} | Attack: {request.attack_type} | "
        f"Asset: {target_asset.asset_id} | Candidates Evaluated: {len(candidate_strats)} | "
        f"Recommendation: {dossier.recommended_strategy_name} (Rank #1)"
    )

    return dossier

@router.get(
    "/config",
    status_code=status.HTTP_200_OK,
    summary="Get Simulation Engine Configuration & Formulas",
    description="Returns default mathematical formulas, configurable weights, action disruption factors, and academic disclaimers."
)
async def get_simulation_config():
    engine = get_simulation_engine()
    return {
        "is_academic_prototype": True,
        "default_weights": {
            "w_SE": engine.default_w_se,
            "w_BI": engine.default_w_bi
        },
        "formulas": {
            "security_effectiveness": "SE = (P + M + T) / 3",
            "business_impact": "BI = ((A + S + U + D) / 4) * DisruptionFactor",
            "decision_score": "DecisionScore = (w_SE * SE) - (w_BI * BI)"
        },
        "component_definitions": {
            "P": "attack-stopping probability scaled to 0-100 (probability * 100)",
            "M": "mitigation strength (0-100)",
            "T": "containment capability (0-100)",
            "A": "asset criticality (0-100)",
            "S": "service importance (0-100)",
            "U": "active user count impact score (0-100)",
            "D": "infrastructure dependency score (0-100)"
        },
        "action_disruption_factors": engine.action_disruption_factors,
        "execution_mode": "SIMULATED_ONLY",
        "disclaimer": (
            "ACADEMIC PROTOTYPE NOTICE: Response simulation and decision scores are educational "
            "decision-support heuristics with configurable weights (0.6, 0.4). No live actions are executed."
        )
    }

@router.get(
    "/incident/{incident_id}",
    response_model=SimulationDossierSchema,
    status_code=status.HTTP_200_OK,
    summary="Get Simulation Dossier for Persisted Incident",
    description="Retrieves or dynamically computes the AI response simulation dossier for a specific MongoDB incident."
)
async def get_incident_simulation(
    incident_id: str = Path(..., description="Unique incident identifier in MongoDB")
):
    incident = IncidentService.get_incident_by_id(incident_id)
    if incident is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Incident with ID '{incident_id}' not found in MongoDB."
        )

    # Resolve target asset for incident
    bia_analyzer = get_bia_analyzer()
    dst_ip = incident.get("destination_ip") or "10.0.0.1"
    target_asset = bia_analyzer.get_asset_by_ip(dst_ip)
    if target_asset is None:
        target_asset = bia_analyzer.get_fallback_asset(dst_ip)

    # Generate or parse candidate strategies
    strat_generator = get_strategy_generator()
    raw_candidates = incident.get("candidate_responses")
    if raw_candidates:
        candidate_strats = [ResponseStrategy(**c) for c in raw_candidates]
    else:
        candidate_strats = strat_generator.generate_candidate_strategies(
            incident=incident,
            asset=target_asset
        )

    sim_engine = get_simulation_engine()
    dossier = sim_engine.simulate_and_rank(
        incident=incident,
        asset=target_asset,
        candidate_strategies=candidate_strats
    )
    return dossier
