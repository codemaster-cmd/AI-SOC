"""
MITRE ATT&CK Context Router
---------------------------
Provides RESTful endpoints to query and inspect the supported MITRE ATT&CK
Enterprise Matrix mappings used for post-classification threat enrichment.
"""

from typing import Dict, Any, Optional
from fastapi import APIRouter, HTTPException, Path, status
from src.module4_mitre.mitre_analyzer import get_mitre_analyzer
from backend.schemas.api_schemas import MitreContextSchema

router = APIRouter(prefix="/api/v1/mitre", tags=["MITRE ATT&CK Context"])

@router.get(
    "/mappings",
    response_model=Dict[str, Any],
    status_code=status.HTTP_200_OK,
    summary="Get MITRE ATT&CK Technique Catalog",
    description="Returns the full catalog of pre-configured MITRE ATT&CK Tactics and Techniques mapped to supported attack categories."
)
async def get_all_mitre_mappings():
    analyzer = get_mitre_analyzer()
    return analyzer.get_all_mappings()

@router.get(
    "/mappings/{attack_type}",
    response_model=MitreContextSchema,
    status_code=status.HTTP_200_OK,
    summary="Get MITRE Context by Attack Category",
    description="Resolves an attack category (or alias, e.g., 'Password Guessing', 'DDoS') to its MITRE ATT&CK context."
)
async def get_mitre_mapping_by_type(
    attack_type: str = Path(..., description="Attack category name or alias (e.g., DoS, PortScan, BruteForce, Phishing)")
):
    analyzer = get_mitre_analyzer()
    context = analyzer.enrich_threat(attack_type=attack_type, prediction="Malicious")
    if context is None or context.get("tactic_id") == "TA_UNKNOWN":
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"No specific MITRE ATT&CK mapping found for attack category '{attack_type}'."
        )
    return context
