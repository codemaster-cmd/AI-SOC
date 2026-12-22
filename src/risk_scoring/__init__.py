"""
Intelligent Risk Score Package
------------------------------
Architectural wrapper for the Intelligent Risk Score Module.
Quantifies incident seriousness and maps into priority tiers (P1 to P4).
"""
from services.risk_scoring import (
    RiskComponents,
    RiskAssessmentResult,
    IntelligentRiskEngine,
    get_risk_engine,
    DEFAULT_TIER_THRESHOLDS,
    SEVERITY_SCALE_MAPPING
)

__all__ = [
    "RiskComponents",
    "RiskAssessmentResult",
    "IntelligentRiskEngine",
    "get_risk_engine",
    "DEFAULT_TIER_THRESHOLDS",
    "SEVERITY_SCALE_MAPPING"
]
