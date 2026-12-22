"""
Module 5: Business Impact Analysis (BIA) Service
-------------------------------------------------
Estimates operational disruption and organizational risk associated with
security incidents and candidate containment actions.

ACADEMIC PROTOTYPE NOTICE:
This module implements an educational, academic heuristic formula designed
for prototyping AI-driven SOC response simulation. It is NOT a certified,
statistically validated, or actuarial financial/risk loss model.
All weights, metrics, and parameters are fully configurable.
"""

import json
import os
from typing import Dict, Any, List, Optional, Union
from pydantic import BaseModel, Field, field_validator
from src.common.logger import get_logger

logger = get_logger("BusinessImpactService")

DEMO_ASSETS_PATH = os.path.join("data", "demo_assets.json")

def normalize_to_hundred(val: Any) -> float:
    """
    Normalizes arbitrary numeric metrics to a strict 0.0 - 100.0 scale.
    - If value <= 10.0 and > 0, treats as 1-10 scale and scales by 10x.
    - Clamps to [0.0, 100.0].
    """
    try:
        f = float(val)
    except (TypeError, ValueError):
        f = 50.0

    if 0.0 < f <= 10.0:
        f = f * 10.0
    return max(0.0, min(100.0, round(f, 2)))

class AssetMetadata(BaseModel):
    """
    Asset metadata model for Business Impact Analysis.
    All component metrics are normalized to a strict 0.0 - 100.0 scale.
    """
    asset_id: str = Field(..., description="Unique enterprise asset identifier (e.g. ASSET-PROD-DB-01)")
    asset_name: str = Field(..., description="Human-readable asset name")
    asset_type: str = Field(default="Server", description="Category: Server, Database, Gateway, Workstation, DomainController")
    ip_address: Optional[str] = Field(default=None, description="Assigned network IP address")
    environment: Optional[str] = Field(default="Production", description="Deployment tier: Production, Staging, Development")
    
    # 0-100 Normalized Impact Component Metrics:
    asset_criticality: float = Field(
        default=50.0, ge=0.0, le=100.0,
        description="A: Fundamental organizational criticality of this node (0-100)"
    )
    service_importance: float = Field(
        default=50.0, ge=0.0, le=100.0,
        description="S: Operational importance of services hosted on this node (0-100)"
    )
    active_user_count_score: float = Field(
        default=50.0, ge=0.0, le=100.0,
        description="U: Scale of active users or business transactions impacted if taken offline (0-100)"
    )
    infrastructure_dependency: float = Field(
        default=50.0, ge=0.0, le=100.0,
        description="D: Level of downstream systems dependent on this node (0-100)"
    )
    
    services: List[str] = Field(default_factory=list, description="List of hosted services")
    description: Optional[str] = Field(default=None, description="Operational role summary")

    @field_validator("asset_criticality", "service_importance", "active_user_count_score", "infrastructure_dependency", mode="before")
    def apply_normalization(cls, v):
        return normalize_to_hundred(v)

class BusinessImpactResult(BaseModel):
    """Structured assessment output produced by the Business Impact Analysis engine."""
    business_impact_score: float = Field(..., ge=0.0, le=100.0, description="Composite BI score (0-100)")
    impact_level: str = Field(..., description="Categorical rating: LOW, MEDIUM, HIGH, CRITICAL")
    component_scores: Dict[str, float] = Field(..., description="Individual normalized scores (A, S, U, D)")
    explanation: str = Field(..., description="Plain-language justification highlighting dominant factors")
    affected_asset_id: str
    affected_asset_name: str
    affected_asset_type: str
    weights_applied: Dict[str, float]
    formula_applied: str = "BI = (w_A*A + w_S*S + w_U*U + w_D*D) / sum(w)"
    is_academic_prototype: bool = True
    disclaimer: str = (
        "ACADEMIC PROTOTYPE NOTICE: This business impact model is an educational heuristic "
        "for prototyping AI-SOC response simulation. It is not an actuarial or certified business loss model."
    )

class BusinessImpactAnalyzer:
    """
    Configurable Business Impact Analysis Engine.
    
    Formula:
        BI = (w_A * A + w_S * S + w_U * U + w_D * D) / (w_A + w_S + w_U + w_D)
    
    When weights are equal (default = 1.0 each):
        BI = (A + S + U + D) / 4
    """

    DEFAULT_WEIGHTS = {
        "A": 1.0,  # Asset Criticality
        "S": 1.0,  # Service Importance
        "U": 1.0,  # Active User Count
        "D": 1.0   # Infrastructure Dependency
    }

    def __init__(self, weights: Optional[Dict[str, float]] = None, demo_assets_file: str = DEMO_ASSETS_PATH):
        self.weights = weights or self.DEFAULT_WEIGHTS.copy()
        self.demo_assets_file = demo_assets_file
        self._demo_assets_catalog: Dict[str, AssetMetadata] = self._load_demo_assets()

    def _load_demo_assets(self) -> Dict[str, AssetMetadata]:
        """Loads and parses verified demo asset profiles from disk."""
        catalog: Dict[str, AssetMetadata] = {}
        if not os.path.exists(self.demo_assets_file):
            logger.warning(f"Demo assets file not found at '{self.demo_assets_file}'. Initializing empty catalog.")
            return catalog

        try:
            with open(self.demo_assets_file, "r", encoding="utf-8") as f:
                data = json.load(f)
            assets_list = data.get("assets", [])
            for item in assets_list:
                asset = AssetMetadata(**item)
                catalog[asset.asset_id] = asset
                if asset.ip_address:
                    catalog[asset.ip_address] = asset
            logger.info(f"Loaded {len(assets_list)} demonstration asset profiles from '{self.demo_assets_file}'.")
            return catalog
        except Exception as e:
            logger.error(f"Failed to load demo assets from '{self.demo_assets_file}': {e}")
            return catalog

    def get_asset_by_ip(self, ip_address: str) -> Optional[AssetMetadata]:
        """Looks up an asset by IP address in the demo catalog."""
        return self._demo_assets_catalog.get(ip_address)

    def get_asset_by_id(self, asset_id: str) -> Optional[AssetMetadata]:
        """Looks up an asset by unique ID in the demo catalog."""
        return self._demo_assets_catalog.get(asset_id)

    def get_all_demo_assets(self) -> List[AssetMetadata]:
        """Returns the list of unique demo assets."""
        seen = set()
        unique = []
        for asset in self._demo_assets_catalog.values():
            if asset.asset_id not in seen:
                seen.add(asset.asset_id)
                unique.append(asset)
        return unique

    def get_fallback_asset(self, ip_address: Optional[str] = None) -> AssetMetadata:
        """Returns a baseline placeholder asset profile when IP is unmapped."""
        return AssetMetadata(
            asset_id="ASSET-GENERIC-UNMAPPED",
            asset_name=f"Unregistered Host ({ip_address or 'Unknown IP'})",
            asset_type="Server",
            ip_address=ip_address,
            environment="Unknown",
            asset_criticality=50.0,
            service_importance=50.0,
            active_user_count_score=50.0,
            infrastructure_dependency=50.0,
            description="Default baseline asset profile applied for unmapped endpoint."
        )

    def calculate_impact(
        self,
        asset: Union[Dict[str, Any], AssetMetadata],
        incident: Optional[Dict[str, Any]] = None,
        custom_weights: Optional[Dict[str, float]] = None
    ) -> BusinessImpactResult:
        """
        Calculates the Business Impact (BI) score for an affected asset.
        
        Formula:
            BI = (w_A * A + w_S * S + w_U * U + w_D * D) / (w_A + w_S + w_U + w_D)
        """
        # Ensure asset is an AssetMetadata instance
        if not isinstance(asset, AssetMetadata):
            asset_model = AssetMetadata(**asset)
        else:
            asset_model = asset

        weights = custom_weights or self.weights
        w_A = max(0.0, float(weights.get("A", 1.0)))
        w_S = max(0.0, float(weights.get("S", 1.0)))
        w_U = max(0.0, float(weights.get("U", 1.0)))
        w_D = max(0.0, float(weights.get("D", 1.0)))

        total_weight = w_A + w_S + w_U + w_D
        if total_weight == 0.0:
            total_weight = 4.0
            w_A = w_S = w_U = w_D = 1.0

        A = asset_model.asset_criticality
        S = asset_model.service_importance
        U = asset_model.active_user_count_score
        D = asset_model.infrastructure_dependency

        # Composite Business Impact Score (0 - 100)
        bi_score = round((w_A * A + w_S * S + w_U * U + w_D * D) / total_weight, 2)

        # Determine Categorical Severity Level
        if bi_score >= 80.0:
            level = "CRITICAL"
        elif bi_score >= 60.0:
            level = "HIGH"
        elif bi_score >= 40.0:
            level = "MEDIUM"
        else:
            level = "LOW"

        # Construct Dynamic Explanation
        explanation = self._generate_explanation(
            bi_score=bi_score,
            level=level,
            A=A,
            S=S,
            U=U,
            D=D,
            asset_name=asset_model.asset_name
        )

        return BusinessImpactResult(
            business_impact_score=bi_score,
            impact_level=level,
            component_scores={
                "asset_criticality": A,
                "service_importance": S,
                "active_user_count_score": U,
                "infrastructure_dependency": D
            },
            explanation=explanation,
            affected_asset_id=asset_model.asset_id,
            affected_asset_name=asset_model.asset_name,
            affected_asset_type=asset_model.asset_type,
            weights_applied={"w_A": w_A, "w_S": w_S, "w_U": w_U, "w_D": w_D},
            formula_applied="BI = (w_A*A + w_S*S + w_U*U + w_D*D) / sum(w)"
        )

    def _generate_explanation(
        self,
        bi_score: float,
        level: str,
        A: float,
        S: float,
        U: float,
        D: float,
        asset_name: str
    ) -> str:
        """Synthesizes a human-readable explanation identifying dominant impact drivers."""
        components = [
            ("asset criticality", A),
            ("service importance", S),
            ("active user count impact", U),
            ("infrastructure dependency", D)
        ]

        # Find key drivers based on impact level
        if level in ["HIGH", "CRITICAL"]:
            high_factors = [name for name, score in components if score >= 70.0]
            if high_factors:
                drivers_str = " and ".join(high_factors)
                return f"{level} business impact ({bi_score:.1f}/100) because the affected asset has high {drivers_str}."
            return f"{level} business impact ({bi_score:.1f}/100) based on elevated overall organizational criticality for '{asset_name}'."
        elif level == "LOW":
            low_factors = [name for name, score in components if score <= 40.0]
            if low_factors:
                drivers_str = " and ".join(low_factors)
                return f"Low business impact ({bi_score:.1f}/100) because the affected asset has low {drivers_str}."
            return f"Low business impact ({bi_score:.1f}/100) as '{asset_name}' has minimal operational exposure."
        else:
            # Medium
            return f"Medium business impact ({bi_score:.1f}/100) reflecting moderate operational dependencies for '{asset_name}'."

# Global singleton instance
_bia_analyzer_instance: Optional[BusinessImpactAnalyzer] = None

def get_bia_analyzer(weights: Optional[Dict[str, float]] = None) -> BusinessImpactAnalyzer:
    """Returns a singleton instance of BusinessImpactAnalyzer."""
    global _bia_analyzer_instance
    if _bia_analyzer_instance is None or weights is not None:
        _bia_analyzer_instance = BusinessImpactAnalyzer(weights=weights)
    return _bia_analyzer_instance
