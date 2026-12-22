"""
Intelligent Risk Score Module
-----------------------------
Quantifies incident seriousness and assigns operational priority tiers (P1 to P4)
for SOC analyst triage.

MATHEMATICAL FORMULATION:
    Risk = (T + A + B + E) / 4

where:
    T = Technical Severity (0 - 100)
    A = Asset Criticality (0 - 100)
    B = Business Value (0 - 100)
    E = Exploit Probability (0 - 100)

CONFIGURABLE PRIORITY TIERS:
    P1 Critical : Score in [80.0, 100.0]  -> Immediate < 15 min containment SLA
    P2 High     : Score in [60.0, 80.0)   -> Accelerated < 1 hr investigation SLA
    P3 Medium   : Score in [40.0, 60.0)   -> Standard < 4 hr triage SLA
    P4 Low      : Score in [0.0, 40.0)    -> Routine < 24 hr review / archival

ARCHITECTURAL SEPARATION OF CONCERNS:
    - Risk Score answers:     "How serious is this incident?"
                              (Quantifies threat posture, urgency, and triage priority)
    - Decision Score answers: "Which response provides the best balance between security
                               and business disruption?"
                              (Evaluates and ranks candidate mitigation actions)
These two metrics serve fundamentally different roles in the AI-SOC lifecycle and
must not be conflated.
"""

from typing import Dict, Any, Optional, Union, Tuple
from pydantic import BaseModel, Field
from src.common.logger import get_logger

logger = get_logger("RiskScoringService")

# Default priority tier cutoffs (configurable)
DEFAULT_TIER_THRESHOLDS = {
    "P1": 80.0,
    "P2": 60.0,
    "P3": 40.0
}

# Qualitative severity to 0-100 mapping
SEVERITY_SCALE_MAPPING = {
    "CRITICAL": 100.0,
    "HIGH": 80.0,
    "MEDIUM": 50.0,
    "LOW": 25.0,
    "INFORMATIONAL": 10.0,
    "INFO": 10.0,
    "BENIGN": 0.0
}

class RiskComponents(BaseModel):
    """Normalized 0-100 components used in the Risk Score formula."""
    T_technical_severity: float = Field(..., ge=0.0, le=100.0, description="T: Technical threat severity (0-100)")
    A_asset_criticality: float = Field(..., ge=0.0, le=100.0, description="A: Fundamental asset criticality (0-100)")
    B_business_value: float = Field(..., ge=0.0, le=100.0, description="B: Operational/service business value (0-100)")
    E_exploit_probability: float = Field(..., ge=0.0, le=100.0, description="E: Attack/exploit probability (0-100)")

class RiskAssessmentResult(BaseModel):
    """Comprehensive incident risk assessment output for SOC alert triage."""
    incident_id: str = Field(..., description="Unique incident or event identifier")
    risk_score: float = Field(..., ge=0.0, le=100.0, description="Risk = (T + A + B + E) / 4")
    priority_tier: str = Field(..., examples=["P1 Critical"], description="P1 Critical, P2 High, P3 Medium, P4 Low")
    priority_code: str = Field(..., examples=["P1"], description="P1, P2, P3, P4")
    components: RiskComponents
    raw_inputs: Dict[str, Any] = Field(default_factory=dict, description="Pre-normalization inputs")
    normalized_inputs: Dict[str, float] = Field(default_factory=dict, description="0-100 normalized scores")
    weights_applied: Dict[str, float] = Field(
        default_factory=lambda: {"w_T": 1.0, "w_A": 1.0, "w_B": 1.0, "w_E": 1.0}
    )
    tier_thresholds_applied: Dict[str, float] = Field(
        default_factory=lambda: DEFAULT_TIER_THRESHOLDS.copy()
    )
    formula_applied: str = "Risk = (T + A + B + E) / 4"
    explanation: str = Field(..., description="Detailed justification of risk score and dominant drivers")
    sla_recommendation: str = Field(..., description="Operational triage action and SLA timeframe")
    module_role: str = "INCIDENT_TRIAGE_SERIOUSNESS"
    is_academic_prototype: bool = True
    disclaimer: str = (
        "ACADEMIC PROTOTYPE NOTICE: The Intelligent Risk Score is an educational triage heuristic "
        "answering 'How serious is this incident?'. It is distinct from the Response Decision Score, "
        "which evaluates candidate mitigation trade-offs."
    )

class IntelligentRiskEngine:
    """
    Evaluates incident telemetry, asset context, and threat detection outputs
    to compute normalized risk scores and assign priority tiers.
    """

    def __init__(
        self,
        tier_thresholds: Optional[Dict[str, float]] = None,
        default_weights: Optional[Dict[str, float]] = None
    ):
        self.tier_thresholds = tier_thresholds or DEFAULT_TIER_THRESHOLDS.copy()
        self.default_weights = default_weights or {
            "w_T": 1.0,
            "w_A": 1.0,
            "w_B": 1.0,
            "w_E": 1.0
        }

    # ------------------------------------------------------------------
    # Normalization Utilities (0.0 - 100.0 Scale)
    # ------------------------------------------------------------------
    @staticmethod
    def normalize_technical_severity(val: Any) -> float:
        """
        Normalizes technical severity to 0.0 - 100.0.
        Accepts:
            - Qualitative string ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL")
            - CVSS score (0.0 - 10.0 scale -> scaled by 10)
            - Direct score (0.0 - 100.0 scale)
        """
        if isinstance(val, str):
            clean_str = val.strip().upper()
            if clean_str in SEVERITY_SCALE_MAPPING:
                return SEVERITY_SCALE_MAPPING[clean_str]
            try:
                val = float(clean_str)
            except ValueError:
                return 50.0

        try:
            f = float(val)
        except (TypeError, ValueError):
            return 50.0

        # If CVSS scale (e.g. 7.5 or 9.8)
        if 0.0 < f <= 10.0:
            f = f * 10.0

        return max(0.0, min(100.0, round(f, 2)))

    @staticmethod
    def normalize_asset_criticality(val: Any) -> float:
        """
        Normalizes asset criticality to 0.0 - 100.0.
        Accepts direct 0-100 or 1-10 rating scale.
        """
        try:
            f = float(val)
        except (TypeError, ValueError):
            return 50.0

        if 0.0 < f <= 10.0:
            f = f * 10.0

        return max(0.0, min(100.0, round(f, 2)))

    @staticmethod
    def normalize_business_value(val: Any) -> float:
        """
        Normalizes business value / service importance to 0.0 - 100.0.
        Accepts direct 0-100 or 1-10 rating scale.
        """
        try:
            f = float(val)
        except (TypeError, ValueError):
            return 50.0

        if 0.0 < f <= 10.0:
            f = f * 10.0

        return max(0.0, min(100.0, round(f, 2)))

    @staticmethod
    def normalize_exploit_probability(val: Any) -> float:
        """
        Normalizes exploit / attack probability to 0.0 - 100.0.
        Accepts:
            - Probability fraction (0.0 <= p <= 1.0 -> scaled * 100)
            - Direct percentage (0.0 - 100.0)
        """
        try:
            f = float(val)
        except (TypeError, ValueError):
            return 50.0

        # If probability fraction (e.g. 0.94 or 0.9991)
        if 0.0 <= f <= 1.0:
            f = f * 100.0

        return max(0.0, min(100.0, round(f, 2)))

    # ------------------------------------------------------------------
    # Priority Tier Classification
    # ------------------------------------------------------------------
    def classify_priority_tier(
        self,
        risk_score: float,
        tier_thresholds: Optional[Dict[str, float]] = None
    ) -> Tuple[str, str]:
        """
        Maps a 0-100 Risk Score into a priority tier and code.
        Returns:
            Tuple of (priority_tier, priority_code), e.g. ("P1 Critical", "P1")
        """
        thresholds = tier_thresholds or self.tier_thresholds
        p1_thresh = thresholds.get("P1", 80.0)
        p2_thresh = thresholds.get("P2", 60.0)
        p3_thresh = thresholds.get("P3", 40.0)

        if risk_score >= p1_thresh:
            return "P1 Critical", "P1"
        elif risk_score >= p2_thresh:
            return "P2 High", "P2"
        elif risk_score >= p3_thresh:
            return "P3 Medium", "P3"
        else:
            return "P4 Low", "P4"

    @staticmethod
    def get_sla_recommendation(priority_code: str) -> str:
        """Returns standard SOC operational triage recommendations by priority code."""
        sla_catalog = {
            "P1": "Immediate containment required within 15 minutes. Escalate to Incident Response Lead and initiate war-room.",
            "P2": "Urgent response required within 1 hour. Assign to Senior SOC Analyst for host and network containment.",
            "P3": "Standard investigation required within 4 hours. Queue for Tier-2 SOC Analyst telemetry review.",
            "P4": "Routine review required within 24 hours. Low severity event eligible for automated log correlation."
        }
        return sla_catalog.get(priority_code, "Review within standard operational SLA.")

    # ------------------------------------------------------------------
    # Risk Score Calculation
    # ------------------------------------------------------------------
    def calculate_risk(
        self,
        technical_severity: Any,
        asset_criticality: Any,
        business_value: Any,
        exploit_probability: Any,
        incident_id: str = "INC-UNKNOWN",
        asset_name: Optional[str] = None,
        custom_weights: Optional[Dict[str, float]] = None,
        custom_thresholds: Optional[Dict[str, float]] = None
    ) -> RiskAssessmentResult:
        """
        Calculates Risk Score:
            Risk = (T + A + B + E) / 4
        or weighted:
            Risk = (w_T*T + w_A*A + w_B*B + w_E*E) / sum(w)

        Args:
            technical_severity: Raw technical severity (str, CVSS, or 0-100 float)
            asset_criticality: Raw asset criticality (1-10 or 0-100 float)
            business_value: Raw business value / service importance (1-10 or 0-100 float)
            exploit_probability: Raw exploit probability (0-1 float or 0-100 percentage)
            incident_id: Identifier of incident or flow event
            asset_name: Optional human-readable asset name for narrative explanation
            custom_weights: Optional custom component weights
            custom_thresholds: Optional custom tier cutoff thresholds

        Returns:
            RiskAssessmentResult with composite score, tier, components, and narrative justification.
        """
        # 1. Normalize all inputs to 0.0 - 100.0
        T = self.normalize_technical_severity(technical_severity)
        A = self.normalize_asset_criticality(asset_criticality)
        B = self.normalize_business_value(business_value)
        E = self.normalize_exploit_probability(exploit_probability)

        # 2. Apply formula
        weights = custom_weights or self.default_weights
        w_T = weights.get("w_T", 1.0)
        w_A = weights.get("w_A", 1.0)
        w_B = weights.get("w_B", 1.0)
        w_E = weights.get("w_E", 1.0)
        total_w = w_T + w_A + w_B + w_E

        if total_w <= 0:
            total_w = 4.0
            w_T = w_A = w_B = w_E = 1.0

        raw_score = (w_T * T + w_A * A + w_B * B + w_E * E) / total_w
        risk_score = round(max(0.0, min(100.0, raw_score)), 2)

        # 3. Classify Priority Tier
        thresholds = custom_thresholds or self.tier_thresholds
        priority_tier, priority_code = self.classify_priority_tier(risk_score, thresholds)
        sla_rec = self.get_sla_recommendation(priority_code)

        # 4. Generate Narrative Explanation
        asset_label = f" on '{asset_name}'" if asset_name else ""
        top_driver = max(
            [("Technical Severity", T), ("Asset Criticality", A), ("Business Value", B), ("Exploit Probability", E)],
            key=lambda x: x[1]
        )
        explanation = (
            f"{priority_tier} (Risk Score: {risk_score:.1f}/100){asset_label}. "
            f"Primary driver is {top_driver[0]} ({top_driver[1]:.1f}/100) alongside "
            f"Technical Severity {T:.1f}, Asset Criticality {A:.1f}, Business Value {B:.1f}, "
            f"and Exploit Probability {E:.1f}%."
        )

        components = RiskComponents(
            T_technical_severity=T,
            A_asset_criticality=A,
            B_business_value=B,
            E_exploit_probability=E
        )

        formula_str = (
            f"Risk = ({w_T}*T + {w_A}*A + {w_B}*B + {w_E}*E) / {total_w}"
            if (w_T != 1.0 or w_A != 1.0 or w_B != 1.0 or w_E != 1.0)
            else "Risk = (T + A + B + E) / 4"
        )

        logger.info(
            f"[RISK ENGINE] Incident: {incident_id} | Score: {risk_score:.2f} | "
            f"Tier: {priority_tier} | T={T:.1f}, A={A:.1f}, B={B:.1f}, E={E:.1f}"
        )

        return RiskAssessmentResult(
            incident_id=incident_id,
            risk_score=risk_score,
            priority_tier=priority_tier,
            priority_code=priority_code,
            components=components,
            raw_inputs={
                "technical_severity": technical_severity,
                "asset_criticality": asset_criticality,
                "business_value": business_value,
                "exploit_probability": exploit_probability
            },
            normalized_inputs={
                "T": T,
                "A": A,
                "B": B,
                "E": E
            },
            weights_applied=weights,
            tier_thresholds_applied=thresholds,
            formula_applied=formula_str,
            explanation=explanation,
            sla_recommendation=sla_rec
        )

# Global singleton
_risk_engine_instance: Optional[IntelligentRiskEngine] = None

def get_risk_engine() -> IntelligentRiskEngine:
    """Returns the singleton instance of IntelligentRiskEngine."""
    global _risk_engine_instance
    if _risk_engine_instance is None:
        _risk_engine_instance = IntelligentRiskEngine()
    return _risk_engine_instance
