"""
Modules 7 & 8: AI Response Simulation & Intelligent Decision Engine
-------------------------------------------------------------------
Simulates mitigation consequences, calculates Security Effectiveness (SE),
evaluates Business Impact (BI), computes Decision Scores, and ranks candidate
strategies to generate an optimal recommendation for analyst approval.

MATHEMATICAL FORMULATIONS:
1. Security Effectiveness:
      SE = (P + M + T) / 3
   where:
      P = attack-stopping probability (normalized to 0-100 scale: prob * 100)
      M = mitigation strength (0-100)
      T = containment capability (0-100)

2. Business Impact:
      BI_base = (A + S + U + D) / 4
      BI_strategy = BI_base * ActionDisruptionFactor
   where:
      A = Asset Criticality (0-100)
      S = Service Importance (0-100)
      U = Active User Count impact (0-100)
      D = Infrastructure Dependency (0-100)

3. Decision Score:
      DecisionScore = (w_SE * SE) - (w_BI * BI)
   Default configurable weights:
      w_SE = 0.6
      w_BI = 0.4

SAFETY & ACADEMIC NOTICE:
- Operates strictly in SIMULATED-ONLY mode (zero real OS/firewall commands).
- Weights (0.6 and 0.4) are prototype configuration values and not claimed
  to be empirically optimal.
"""

from typing import Dict, Any, List, Optional, Tuple, Union
from pydantic import BaseModel, Field
from services.response_strategy import ResponseStrategy
from services.business_impact import AssetMetadata, get_bia_analyzer
from src.common.logger import get_logger

logger = get_logger("SimulationEngine")

# Configurable action disruption factors (fraction of asset operational impact caused by action)
DEFAULT_ACTION_DISRUPTION_FACTORS = {
    "MONITOR_ONLY": 0.0,      # Zero operational disruption to host/services
    "BLOCK_IP": 0.05,         # Perimeter block: minimal impact on legitimate target asset users
    "RATE_LIMIT": 0.25,       # Traffic shaping: moderate latency impact on legitimate traffic
    "DISABLE_ACCOUNT": 0.20,  # Account suspension: single user impacted
    "ISOLATE_HOST": 1.00      # Host quarantine: complete operational loss of asset
}

class SimulationCandidate(BaseModel):
    """Evaluated candidate mitigation strategy ready for frontend comparison table rendering."""
    rank: int = Field(..., description="Decision ranking (1 = most optimal recommendation)")
    strategy_id: str
    strategy_name: str
    action_type: str
    security_effectiveness: float = Field(..., ge=0.0, le=100.0, description="SE = (P + M + T) / 3")
    se_components: Dict[str, float] = Field(..., description="P (stopping prob*100), M (strength), T (containment)")
    business_impact: float = Field(..., ge=0.0, le=100.0, description="BI evaluated for this specific strategy")
    bi_components: Dict[str, float] = Field(..., description="A (criticality), S (importance), U (users), D (dependency)")
    disruption_factor: float = Field(..., ge=0.0, le=1.0, description="Action-specific disruption factor")
    decision_score: float = Field(..., description="DecisionScore = (w_SE * SE) - (w_BI * BI)")
    is_recommended: bool = Field(default=False, description="True for the top-ranked strategy")
    simulated_command: str
    explanation: str
    execution_mode: str = "SIMULATED_ONLY"
    is_real_action: bool = False

class SimulationDossier(BaseModel):
    """Complete simulation dossier containing ranked candidates and recommendation."""
    incident_id: str
    attack_type: str
    affected_asset_id: str
    affected_asset_name: str
    weights_applied: Dict[str, float] = Field(
        default_factory=lambda: {"w_SE": 0.6, "w_BI": 0.4}
    )
    formula_applied: str = "DecisionScore = (0.6 * SE) - (0.4 * BI)"
    recommended_strategy_id: str
    recommended_strategy_name: str
    recommended_action_type: str
    recommendation_summary: str
    candidate_comparison_table: List[SimulationCandidate]
    is_academic_prototype: bool = True
    disclaimer: str = (
        "ACADEMIC PROTOTYPE NOTICE: Response simulation and decision scores are educational "
        "decision-support heuristics with configurable weights (0.6, 0.4). No live actions are executed."
    )

class ResponseSimulationEngine:
    """
    Simulates candidate mitigation strategies and computes multi-criteria decision scores.
    """

    def __init__(
        self,
        default_w_se: float = 0.6,
        default_w_bi: float = 0.4,
        action_disruption_factors: Optional[Dict[str, float]] = None
    ):
        self.default_w_se = default_w_se
        self.default_w_bi = default_w_bi
        self.action_disruption_factors = (
            action_disruption_factors or DEFAULT_ACTION_DISRUPTION_FACTORS.copy()
        )

    def calculate_security_effectiveness(
        self,
        strategy: ResponseStrategy
    ) -> Tuple[float, Dict[str, float]]:
        """
        Calculates Security Effectiveness:
            SE = (P + M + T) / 3
        """
        # P = attack stopping probability scaled to 0-100
        P = round(strategy.estimated_attack_stopping_probability * 100.0, 2)
        M = round(strategy.mitigation_strength, 2)
        T = round(strategy.containment_capability, 2)

        se_score = round((P + M + T) / 3.0, 2)
        components = {
            "P_stopping_probability": P,
            "M_mitigation_strength": M,
            "T_containment_capability": T
        }
        return se_score, components

    def calculate_strategy_business_impact(
        self,
        asset: AssetMetadata,
        strategy: ResponseStrategy,
        apply_disruption_factor: bool = True
    ) -> Tuple[float, Dict[str, float], float]:
        """
        Calculates Business Impact:
            BI_base = (A + S + U + D) / 4
            BI = BI_base * DisruptionFactor
        """
        A = round(asset.asset_criticality, 2)
        S = round(asset.service_importance, 2)
        U = round(asset.active_user_count_score, 2)
        D = round(asset.infrastructure_dependency, 2)

        base_bi = round((A + S + U + D) / 4.0, 2)

        if apply_disruption_factor:
            action_type = strategy.action_type.upper()
            factor = self.action_disruption_factors.get(action_type, 0.50)
            effective_bi = round(base_bi * factor, 2)
        else:
            factor = 1.0
            effective_bi = base_bi

        components = {
            "A_asset_criticality": A,
            "S_service_importance": S,
            "U_active_user_count": U,
            "D_infrastructure_dependency": D,
            "base_asset_bi": base_bi
        }
        return effective_bi, components, factor

    def calculate_decision_score(
        self,
        security_effectiveness: float,
        business_impact: float,
        w_se: Optional[float] = None,
        w_bi: Optional[float] = None
    ) -> float:
        """
        Calculates Decision Score:
            DecisionScore = (w_SE * SE) - (w_BI * BI)
        """
        w_se_val = self.default_w_se if w_se is None else w_se
        w_bi_val = self.default_w_bi if w_bi is None else w_bi
        score = (w_se_val * security_effectiveness) - (w_bi_val * business_impact)
        return round(score, 2)

    def simulate_and_rank(
        self,
        incident: Dict[str, Any],
        asset: AssetMetadata,
        candidate_strategies: List[ResponseStrategy],
        w_se: Optional[float] = None,
        w_bi: Optional[float] = None,
        apply_disruption_factor: bool = True
    ) -> SimulationDossier:
        """
        Evaluates, scores, and ranks all candidate response strategies.
        Returns a complete SimulationDossier formatted for frontend table display.
        """
        w_se_val = self.default_w_se if w_se is None else w_se
        w_bi_val = self.default_w_bi if w_bi is None else w_bi

        incident_id = str(incident.get("incident_id") or incident.get("event_id") or "EVT-SIM")
        attack_type = incident.get("attack_type") or incident.get("attack_category") or "Unknown"

        evaluated_candidates: List[Dict[str, Any]] = []

        for strat in candidate_strategies:
            se, se_comp = self.calculate_security_effectiveness(strat)
            bi, bi_comp, factor = self.calculate_strategy_business_impact(
                asset=asset,
                strategy=strat,
                apply_disruption_factor=apply_disruption_factor
            )
            decision_score = self.calculate_decision_score(se, bi, w_se=w_se_val, w_bi=w_bi_val)

            # Generate individual candidate rationale
            explanation = (
                f"{strat.name}: Security Effectiveness {se:.1f}/100 with expected "
                f"Business Impact of {bi:.1f}/100 on '{asset.asset_name}', yielding Decision Score of {decision_score:.2f}."
            )

            evaluated_candidates.append({
                "strategy": strat,
                "se": se,
                "se_comp": se_comp,
                "bi": bi,
                "bi_comp": bi_comp,
                "factor": factor,
                "decision_score": decision_score,
                "explanation": explanation
            })

        # Rank candidates by Decision Score descending
        evaluated_candidates.sort(key=lambda x: x["decision_score"], reverse=True)

        # Build final table rows with rank and recommendation flag
        table_rows: List[SimulationCandidate] = []
        for idx, item in enumerate(evaluated_candidates, start=1):
            is_rec = (idx == 1)
            strat: ResponseStrategy = item["strategy"]
            table_rows.append(SimulationCandidate(
                rank=idx,
                strategy_id=strat.strategy_id,
                strategy_name=strat.name,
                action_type=strat.action_type,
                security_effectiveness=item["se"],
                se_components=item["se_comp"],
                business_impact=item["bi"],
                bi_components=item["bi_comp"],
                disruption_factor=item["factor"],
                decision_score=item["decision_score"],
                is_recommended=is_rec,
                simulated_command=strat.simulated_command,
                explanation=item["explanation"]
            ))

        # Overall recommendation summary
        if table_rows:
            top = table_rows[0]
            rec_id = top.strategy_id
            rec_name = top.strategy_name
            rec_action = top.action_type
            rec_summary = (
                f"RECOMMENDATION: Apply '{rec_name}' (Rank #1, Decision Score: {top.decision_score:.2f}). "
                f"It achieves {top.security_effectiveness:.1f}/100 Security Effectiveness while limiting "
                f"operational disruption to {top.business_impact:.1f}/100 on target '{asset.asset_name}'."
            )
        else:
            rec_id = "STRAT-MONITOR-ONLY"
            rec_name = "Passive Telemetry & Enhanced Audit Logging"
            rec_action = "MONITOR_ONLY"
            rec_summary = "No active candidate strategies evaluated. Defaulting to passive monitoring."

        logger.info(
            f"Simulation completed for incident '{incident_id}': Ranked {len(table_rows)} candidates. "
            f"Top recommendation: '{rec_name}' (Score: {table_rows[0].decision_score if table_rows else 0.0})."
        )

        return SimulationDossier(
            incident_id=incident_id,
            attack_type=attack_type,
            affected_asset_id=asset.asset_id,
            affected_asset_name=asset.asset_name,
            weights_applied={"w_SE": w_se_val, "w_BI": w_bi_val},
            formula_applied=f"DecisionScore = ({w_se_val} * SE) - ({w_bi_val} * BI)",
            recommended_strategy_id=rec_id,
            recommended_strategy_name=rec_name,
            recommended_action_type=rec_action,
            recommendation_summary=rec_summary,
            candidate_comparison_table=table_rows
        )

# Global singleton
_simulation_engine_instance: Optional[ResponseSimulationEngine] = None

def get_simulation_engine(w_se: float = 0.6, w_bi: float = 0.4) -> ResponseSimulationEngine:
    """Returns singleton instance of ResponseSimulationEngine."""
    global _simulation_engine_instance
    if _simulation_engine_instance is None:
        _simulation_engine_instance = ResponseSimulationEngine(default_w_se=w_se, default_w_bi=w_bi)
    return _simulation_engine_instance
