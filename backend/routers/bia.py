"""
Business Impact Analysis Router
--------------------------------
Provides RESTful endpoints for:
- Calculating business impact scores using the configurable formula:
    BI = (w_A*A + w_S*S + w_U*U + w_D*D) / sum(w)
- Inspecting the demonstration enterprise asset catalog
"""

from typing import List, Dict, Any, Optional
from fastapi import APIRouter, HTTPException, Path, status
from pydantic import BaseModel, Field
from services.business_impact import (
    AssetMetadata,
    BusinessImpactResult,
    get_bia_analyzer
)

router = APIRouter(prefix="/api/v1/bia", tags=["Business Impact Analysis"])

class BIACalculateRequest(BaseModel):
    asset: AssetMetadata
    incident: Optional[Dict[str, Any]] = None
    custom_weights: Optional[Dict[str, float]] = Field(
        default=None,
        description="Optional custom weights: {'A': 1.0, 'S': 1.0, 'U': 1.0, 'D': 1.0}"
    )

@router.post(
    "/calculate",
    response_model=BusinessImpactResult,
    status_code=status.HTTP_200_OK,
    summary="Calculate Business Impact",
    description="Calculates operational disruption score, impact level, and plain-language explanation for an affected asset."
)
async def calculate_business_impact(payload: BIACalculateRequest):
    analyzer = get_bia_analyzer()
    result = analyzer.calculate_impact(
        asset=payload.asset,
        incident=payload.incident,
        custom_weights=payload.custom_weights
    )
    return result

@router.get(
    "/assets",
    response_model=List[AssetMetadata],
    status_code=status.HTTP_200_OK,
    summary="List Demonstration Asset Profiles",
    description="Returns pre-configured demonstration enterprise asset profiles (Payment DB, Ingress Gateway, Domain Controller, Sandbox VM)."
)
async def list_demo_assets():
    analyzer = get_bia_analyzer()
    return analyzer.get_all_demo_assets()

@router.get(
    "/assets/{identifier}",
    response_model=AssetMetadata,
    status_code=status.HTTP_200_OK,
    summary="Get Asset by ID or IP Address",
    description="Retrieves asset metadata by its unique asset_id (e.g., ASSET-PROD-DB-01) or IP address."
)
async def get_asset(
    identifier: str = Path(..., description="Asset identifier (asset_id or ip_address)")
):
    analyzer = get_bia_analyzer()
    asset = analyzer.get_asset_by_id(identifier) or analyzer.get_asset_by_ip(identifier)
    if asset is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Asset '{identifier}' not found in the demonstration asset catalog."
        )
    return asset
