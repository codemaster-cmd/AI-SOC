"""
Response Strategy Router
------------------------
Provides RESTful endpoints for:
- Querying the catalog of mitigation response strategies
- Generating candidate strategies conditioned on attack category and affected asset type
"""

from typing import List, Dict, Any, Optional
from fastapi import APIRouter, HTTPException, Path, status
from pydantic import BaseModel, Field
from services.response_strategy import (
    ResponseStrategy,
    StrategyGenerationResult,
    get_strategy_generator
)
from services.business_impact import AssetMetadata, get_bia_analyzer

router = APIRouter(prefix="/api/v1/strategies", tags=["Response Strategy Generation"])

class StrategyGenerateRequest(BaseModel):
    incident_id: Optional[str] = Field(default="EVT-SIM-01")
    attack_type: str = Field(..., examples=["DoS"], description="Attack classification (e.g. DoS, PortScan, BruteForce, Botnet)")
    prediction: Optional[str] = Field(default="Malicious", description="'Malicious' or 'Benign'")
    source_ip: Optional[str] = Field(default="192.168.1.100")
    destination_ip: Optional[str] = Field(default="10.0.0.50")
    destination_port: Optional[int] = Field(default=80)
    asset_id: Optional[str] = Field(default=None, description="Optional asset identifier from demo catalog")
    asset: Optional[AssetMetadata] = Field(default=None, description="Optional explicit asset metadata")

@router.get(
    "",
    response_model=List[ResponseStrategy],
    status_code=status.HTTP_200_OK,
    summary="List Response Strategy Library",
    description="Returns the full catalog of mitigation strategy templates (BLOCK_IP, RATE_LIMIT, ISOLATE_HOST, DISABLE_ACCOUNT, MONITOR_ONLY)."
)
async def list_strategies():
    generator = get_strategy_generator()
    return generator.get_all_strategies()

@router.get(
    "/{strategy_id}",
    response_model=ResponseStrategy,
    status_code=status.HTTP_200_OK,
    summary="Get Strategy by ID",
    description="Retrieves template details for a specific strategy (e.g., STRAT-BLOCK-IP)."
)
async def get_strategy(
    strategy_id: str = Path(..., description="Unique strategy identifier (e.g., STRAT-BLOCK-IP, STRAT-RATE-LIMIT)")
):
    generator = get_strategy_generator()
    strategy = generator.get_strategy_by_id(strategy_id)
    if strategy is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Strategy '{strategy_id}' was not found in the response library."
        )
    return strategy

@router.post(
    "/generate",
    response_model=StrategyGenerationResult,
    status_code=status.HTTP_200_OK,
    summary="Generate Candidate Mitigation Strategies",
    description="Generates multiple candidate response strategies tailored to the attack category and target asset type (Simulated Only)."
)
async def generate_strategies(payload: StrategyGenerateRequest):
    generator = get_strategy_generator()
    bia_analyzer = get_bia_analyzer()

    # Determine target asset
    target_asset = payload.asset
    if target_asset is None and payload.asset_id:
        target_asset = bia_analyzer.get_asset_by_id(payload.asset_id)
    if target_asset is None and payload.destination_ip:
        target_asset = bia_analyzer.get_asset_by_ip(payload.destination_ip)
    if target_asset is None:
        target_asset = bia_analyzer.get_fallback_asset(payload.destination_ip)

    incident_dict = {
        "incident_id": payload.incident_id or "EVT-SIM-01",
        "prediction": payload.prediction or "Malicious",
        "attack_type": payload.attack_type,
        "source_ip": payload.source_ip,
        "destination_ip": payload.destination_ip,
        "destination_port": payload.destination_port
    }

    candidates = generator.generate_candidate_strategies(
        incident=incident_dict,
        asset=target_asset
    )

    return StrategyGenerationResult(
        incident_id=incident_dict["incident_id"],
        attack_type=payload.attack_type,
        affected_asset_type=target_asset.asset_type,
        candidate_count=len(candidates),
        strategies=candidates
    )
