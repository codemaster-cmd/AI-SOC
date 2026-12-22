"""
Pydantic API Schemas for FastAPI Backend
----------------------------------------
Defines strict request/response data models with OpenAPI documentation.
"""

from typing import Dict, Any, List, Optional
from pydantic import BaseModel, Field, field_validator
import uuid

# --- Health Schema ---
class HealthResponse(BaseModel):
    status: str = Field(..., examples=["healthy"])
    model_version: str = Field(..., examples=["xgboost_v1.0"])
    model_type: str = Field(..., examples=["XGBClassifier"])
    supported_classes: List[str] = Field(..., examples=[["BENIGN", "Botnet", "BruteForce", "DoS", "PortScan"]])
    supported_features_count: int = Field(..., examples=[36])
    database_connected: Optional[bool] = Field(default=None, examples=[True], description="Status of MongoDB connection")
    timestamp: str = Field(..., examples=["2026-09-18T12:00:00Z"])

# --- Direct Threat Predict Schemas ---
class ThreatPredictRequest(BaseModel):
    features: Dict[str, Any] = Field(
        ...,
        description="Dictionary of numerical network flow features (Flow Duration, Total Fwd Packets, etc.)",
        examples=[{
            "Destination Port": 80,
            "Flow Duration": 25000,
            "Total Fwd Packets": 60,
            "Total Backward Packets": 1,
            "Flow Bytes/s": 120000.0,
            "Flow Packets/s": 2440.0,
            "SYN Flag Count": 1
        }]
    )
    threshold: Optional[float] = Field(
        default=0.50,
        ge=0.0,
        le=1.0,
        description="Decision boundary threshold for classifying an event as Malicious"
    )
    strict: Optional[bool] = Field(
        default=False,
        description="If True, all 36 features must be present; if False, missing features are imputed with medians."
    )

class ThreatPredictResponse(BaseModel):
    prediction: str = Field(..., examples=["Malicious"], description="High-level classification (Malicious / Benign)")
    attack_category: str = Field(..., examples=["DoS"], description="Specific attack class identified by model")
    attack_probability: float = Field(..., examples=[0.9981], ge=0.0, le=1.0, description="Empirical probability of malicious intent")
    threshold_applied: float = Field(..., examples=[0.50], description="Threshold used for decision")
    model_version: str = Field(..., examples=["xgboost_v1.0"])
    timestamp: str = Field(..., examples=["2026-09-18T12:00:00Z"])
    class_probabilities: Dict[str, float] = Field(..., description="Probability breakdown across all target classes")
    top_contributing_features: Dict[str, float] = Field(..., description="Top feature contributions for explainability")
    shap_explanation: Optional[Dict[str, Any]] = Field(default=None, description="SHAP feature contributions and explanation")
    explanation_summary: Optional[str] = Field(default=None, description="Concise SOC analyst explanation")
    features: Dict[str, float] = Field(..., description="Sanitized and aligned input feature values")

# --- Security Log Analysis Schemas ---
class LogAnalysisRequest(BaseModel):
    event_id: Optional[str] = Field(default=None, description="Unique event identifier (auto-generated if omitted)")
    source_ip: str = Field(..., examples=["192.168.1.105"], description="Source IP of network flow")
    destination_ip: str = Field(..., examples=["10.0.0.50"], description="Destination IP of target asset")
    source_port: Optional[int] = Field(default=None, ge=0, le=65535, description="Source port")
    destination_port: int = Field(..., ge=1, le=65535, examples=[80], description="Target service port")
    protocol: Optional[str] = Field(default="TCP", examples=["TCP"], description="Transport protocol")
    features: Dict[str, Any] = Field(
        ...,
        description="Flow statistics and telemetry metrics (packet lengths, flags, byte rates)",
        examples=[{
            "Flow Duration": 20000,
            "Total Fwd Packets": 65,
            "Total Backward Packets": 1,
            "Flow Bytes/s": 132000.0,
            "SYN Flag Count": 1
        }]
    )
    threshold: Optional[float] = Field(default=0.50, ge=0.0, le=1.0, description="Custom detection threshold")

    @field_validator("event_id", mode="before")
    def set_default_event_id(cls, v):
        return v if v else str(uuid.uuid4())

# --- MITRE ATT&CK Schema ---
class MitreContextSchema(BaseModel):
    attack_type: str = Field(..., examples=["DoS"])
    tactic: str = Field(..., examples=["Impact"])
    tactic_id: str = Field(..., examples=["TA0040"])
    technique_id: str = Field(..., examples=["T1498"])
    technique_name: str = Field(..., examples=["Network Denial of Service"])
    sub_technique: Optional[str] = Field(default=None, examples=["T1498.001"])
    severity: Optional[str] = Field(default="HIGH", examples=["HIGH"])
    description: str = Field(..., examples=["Adversary attempting to degrade or disrupt network service availability."])
    mitre_url: Optional[str] = Field(default=None, examples=["https://attack.mitre.org/techniques/T1498/"])
    mapping_confidence: Optional[str] = Field(default="DETERMINISTIC_MAPPING", examples=["DETERMINISTIC_MAPPING"])

# --- Business Impact Analysis Schema ---
class BIAResponseSchema(BaseModel):
    business_impact_score: float = Field(..., examples=[82.5], ge=0.0, le=100.0)
    impact_level: str = Field(..., examples=["HIGH"], description="LOW, MEDIUM, HIGH, CRITICAL")
    component_scores: Dict[str, float] = Field(..., description="Component scores (A, S, U, D)")
    explanation: str = Field(..., examples=["High business impact because the affected asset has high service importance and infrastructure dependency."])
    affected_asset_id: str = Field(..., examples=["ASSET-PROD-DB-01"])
    affected_asset_name: str = Field(..., examples=["Primary Payment & Transaction Database"])
    affected_asset_type: str = Field(..., examples=["Database"])
    formula_applied: str = Field(default="BI = (w_A*A + w_S*S + w_U*U + w_D*D) / sum(w)")
    is_academic_prototype: bool = Field(default=True)
    disclaimer: Optional[str] = Field(default=None)

# --- Response Strategy Schema ---
class CandidateStrategySchema(BaseModel):
    strategy_id: str = Field(..., examples=["STRAT-BLOCK-IP"])
    name: str = Field(..., examples=["Perimeter Firewall Source IP Block"])
    action_type: str = Field(..., examples=["BLOCK_IP"])
    description: str = Field(..., examples=["Inject drop rule on border router targeting adversary IP."])
    applicable_attack_types: List[str] = Field(default_factory=list)
    applicable_asset_types: List[str] = Field(default_factory=list)
    mitigation_strength: float = Field(..., examples=[85.0], ge=0.0, le=100.0)
    containment_capability: float = Field(..., examples=[90.0], ge=0.0, le=100.0)
    estimated_attack_stopping_probability: float = Field(..., examples=[0.88], ge=0.0, le=1.0)
    simulated_command: str = Field(..., examples=["iptables -I INPUT -s 192.168.1.10 -j DROP"])
    target_entity: str = Field(default="source_ip")
    operational_overhead: str = Field(default="LOW")
    disruption_risk: str = Field(default="LOW")
    execution_mode: str = Field(default="SIMULATED_ONLY")
    is_real_action: bool = Field(default=False)
    disclaimer: Optional[str] = Field(default=None)

# --- AI Response Simulation & Decision Schemas ---
class SimulationCandidateSchema(BaseModel):
    rank: int = Field(..., examples=[1])
    strategy_id: str = Field(..., examples=["STRAT-BLOCK-IP"])
    strategy_name: str = Field(..., examples=["Perimeter Firewall Source IP Block"])
    action_type: str = Field(..., examples=["BLOCK_IP"])
    security_effectiveness: float = Field(..., examples=[87.67], ge=0.0, le=100.0)
    se_components: Dict[str, float]
    business_impact: float = Field(..., examples=[4.63], ge=0.0, le=100.0)
    bi_components: Dict[str, float]
    disruption_factor: float = Field(..., examples=[0.05])
    decision_score: float = Field(..., examples=[50.75])
    is_recommended: bool = Field(default=False)
    simulated_command: str
    explanation: str
    execution_mode: str = "SIMULATED_ONLY"
    is_real_action: bool = False

class SimulationDossierSchema(BaseModel):
    incident_id: str
    attack_type: str
    affected_asset_id: str
    affected_asset_name: str
    weights_applied: Dict[str, float]
    formula_applied: str
    recommended_strategy_id: str
    recommended_strategy_name: str
    recommended_action_type: str
    recommendation_summary: str
    candidate_comparison_table: List[SimulationCandidateSchema]
    is_academic_prototype: bool = True
    disclaimer: str

# --- Intelligent Risk Score Schema ---
class RiskComponentsSchema(BaseModel):
    T_technical_severity: float = Field(..., ge=0.0, le=100.0)
    A_asset_criticality: float = Field(..., ge=0.0, le=100.0)
    B_business_value: float = Field(..., ge=0.0, le=100.0)
    E_exploit_probability: float = Field(..., ge=0.0, le=100.0)

class RiskAssessmentSchema(BaseModel):
    incident_id: str
    risk_score: float = Field(..., ge=0.0, le=100.0, examples=[82.5])
    priority_tier: str = Field(..., examples=["P1 Critical"])
    priority_code: str = Field(..., examples=["P1"])
    components: RiskComponentsSchema
    raw_inputs: Dict[str, Any] = Field(default_factory=dict)
    normalized_inputs: Dict[str, float] = Field(default_factory=dict)
    weights_applied: Dict[str, float] = Field(default_factory=dict)
    tier_thresholds_applied: Dict[str, float] = Field(default_factory=dict)
    formula_applied: str = "Risk = (T + A + B + E) / 4"
    explanation: str
    sla_recommendation: str
    module_role: str = "INCIDENT_TRIAGE_SERIOUSNESS"
    is_academic_prototype: bool = True
    disclaimer: str

class LogAnalysisResponse(BaseModel):
    event_id: str
    timestamp: str
    source_ip: str
    destination_ip: str
    destination_port: int
    protocol: str
    prediction: str = Field(..., examples=["Malicious"])
    attack_category: str = Field(..., examples=["DoS"])
    attack_probability: float = Field(..., examples=[0.9991])
    confidence_score: float = Field(..., examples=[0.9991])
    severity: Optional[str] = Field(default="MEDIUM", examples=["HIGH"], description="Assigned severity rating")
    approval_status: Optional[str] = Field(default="PENDING_REVIEW", examples=["PENDING_REVIEW"])
    execution_status: Optional[str] = Field(default="PENDING_APPROVAL", examples=["PENDING_APPROVAL"], description="PENDING_APPROVAL, EXECUTED_SIMULATED, NOT_EXECUTED")
    is_executed: Optional[bool] = Field(default=False, description="True once simulated action has executed")
    persisted: Optional[bool] = Field(default=False, examples=[True], description="Indicates if record was stored in MongoDB")
    model_version: str
    mitre_context: Optional[MitreContextSchema] = Field(
        default=None,
        description="Enriched MITRE ATT&CK contextual mapping for confirmed malicious events"
    )
    business_impact: Optional[BIAResponseSchema] = Field(
        default=None,
        description="Business Impact Analysis evaluating operational disruption on the affected asset"
    )
    candidate_responses: Optional[List[CandidateStrategySchema]] = Field(
        default=None,
        description="Candidate response strategies generated for incident mitigation (simulated only)"
    )
    simulation_results: Optional[List[SimulationCandidateSchema]] = Field(
        default=None,
        description="Ranked candidate strategies with Security Effectiveness, Business Impact, and Decision Scores"
    )
    recommended_response: Optional[SimulationCandidateSchema] = Field(
        default=None,
        description="Top-ranked mitigation strategy recommended by the Intelligent Decision Engine"
    )
    decision_score: Optional[float] = Field(
        default=None,
        description="Composite Decision Score of the top recommended response strategy"
    )
    risk_score: Optional[float] = Field(
        default=None,
        description="Composite Intelligent Risk Score quantifying incident seriousness: Risk = (T + A + B + E) / 4"
    )
    priority_tier: Optional[str] = Field(
        default=None,
        description="Operational triage tier: P1 Critical, P2 High, P3 Medium, P4 Low"
    )
    risk_assessment: Optional[RiskAssessmentSchema] = Field(
        default=None,
        description="Complete Risk Score assessment dossier"
    )
    top_contributing_features: Dict[str, float]
    shap_explanation: Optional[Dict[str, Any]] = Field(
        default=None,
        description="Explainable AI (SHAP) feature contributions, top factors, and analyst explanation"
    )
    explanation_summary: Optional[str] = Field(
        default=None,
        description="Concise plain-language SOC analyst explanation from SHAP output"
    )
    analysis_summary: str

# --- Incident Schemas (MongoDB) ---
class IncidentResponse(BaseModel):
    incident_id: str
    timestamp: str
    source_ip: str
    destination_ip: str
    source_port: Optional[int] = None
    destination_port: int
    protocol: str = "TCP"
    prediction: str
    attack_probability: float
    attack_type: Optional[str] = None
    severity: str = "MEDIUM"
    model_version: str = "xgboost_v1.0"
    top_contributing_features: Optional[Dict[str, float]] = None
    shap_explanation: Optional[Dict[str, Any]] = None
    explanation_summary: Optional[str] = None
    mitre_info: Optional[Dict[str, Any]] = None
    risk_score: Optional[float] = None
    priority_tier: Optional[str] = None
    business_impact: Optional[Dict[str, Any]] = None
    candidate_responses: Optional[List[Dict[str, Any]]] = None
    recommended_response: Optional[Dict[str, Any]] = None
    modified_response: Optional[Dict[str, Any]] = None
    decision_score: Optional[float] = None
    approval_status: str = "PENDING_REVIEW"
    execution_status: str = "PENDING_APPROVAL"
    is_executed: bool = False
    analyst_decision: Optional[Dict[str, Any]] = None
    analyst_notes: Optional[str] = None
    created_at: Optional[str] = None
    updated_at: Optional[str] = None

class IncidentStatusUpdateRequest(BaseModel):
    status: str = Field(..., examples=["APPROVED"], description="New status: PENDING_REVIEW, APPROVED, REJECTED, AUTO_RESOLVED")
    analyst_notes: Optional[str] = Field(default=None, examples=["False positive verified by network security team."])
    actor: Optional[str] = Field(default="soc_analyst", examples=["soc_analyst_1"])

class IncidentStatusUpdateResponse(BaseModel):
    incident_id: str
    new_status: str
    updated: bool
    message: str

# --- Human-in-the-Loop (HITL) Governance Schemas ---
class ApproveIncidentRequest(BaseModel):
    analyst_id: str = Field(default="soc_analyst_1", examples=["soc_analyst_1"], description="Identifier of approving analyst")
    notes: Optional[str] = Field(default="Recommended response strategy approved by SOC analyst.", examples=["Approved after traffic verification."])

class RejectIncidentRequest(BaseModel):
    analyst_id: str = Field(default="soc_analyst_1", examples=["soc_analyst_1"], description="Identifier of rejecting analyst")
    reason: str = Field(..., examples=["False positive verified by Tier-2 investigation."], description="Mandatory justification for mitigation rejection")
    notes: Optional[str] = Field(default=None, examples=["Traffic matches scheduled backup synchronization."])

class ModifyIncidentRequest(BaseModel):
    analyst_id: str = Field(default="soc_analyst_1", examples=["soc_analyst_1"], description="Identifier of modifying analyst")
    selected_strategy_id: Optional[str] = Field(default=None, examples=["STRAT-BLOCK-IP"], description="Alternative strategy ID selected from candidates")
    custom_command: Optional[str] = Field(default=None, examples=["iptables -I INPUT -s 172.16.0.4 -j DROP"], description="Custom simulated command syntax")
    justification: str = Field(..., examples=["Downgrading from host isolation to perimeter drop to prevent database disruption."])
    custom_parameters: Optional[Dict[str, Any]] = Field(default=None, description="Optional override parameters")

class ExecuteIncidentRequest(BaseModel):
    actor: str = Field(default="soc_automation_agent", examples=["soc_automation_agent"], description="Entity attempting mitigation execution")

class GovernanceActionResponse(BaseModel):
    incident_id: str
    action: str = Field(..., examples=["APPROVED"], description="APPROVED, REJECTED, MODIFIED, or EXECUTED_SIMULATED")
    approval_status: str = Field(..., examples=["APPROVED"])
    execution_status: str = Field(..., examples=["EXECUTED_SIMULATED"])
    is_executed: bool
    executed_command: Optional[str] = Field(default=None, examples=["iptables -I INPUT -s 172.16.0.4 -j DROP"])
    decision_record: Optional[Dict[str, Any]] = None
    audit_log_id: Optional[str] = None
    message: str
    execution_mode: str = "SIMULATED_ONLY"
    is_real_action: bool = False
