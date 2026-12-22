"""
Pydantic schemas for the AI-Powered SOC platform.
Enforces strict type safety and structured data contracts between all 9 modules.
"""

from typing import List, Dict, Any, Optional
from pydantic import BaseModel, Field
from datetime import datetime

class RawLogEvent(BaseModel):
    timestamp: datetime = Field(default_factory=datetime.utcnow)
    source_ip: str
    destination_ip: str
    source_port: int
    destination_port: int
    protocol: str = "TCP"
    features: Dict[str, float] = Field(default_factory=dict)
    raw_label: Optional[str] = None

class DetectionResult(BaseModel):
    is_threat: bool
    attack_type: str
    confidence_score: float = Field(ge=0.0, le=1.0)
    model_name: str
    feature_contributions: Optional[Dict[str, float]] = None

class MitreContext(BaseModel):
    tactic_id: str
    tactic_name: str
    technique_id: str
    technique_name: str
    sub_technique: Optional[str] = None
    severity: str
    severity_score: float
    description: str

class BIAAssessment(BaseModel):
    target_ip: str
    target_hostname: str
    asset_criticality: int = Field(ge=1, le=10)
    environment: str
    bia_score: float = Field(ge=0.0, le=100.0)
    affected_services: List[str] = Field(default_factory=list)
    impact_summary: str

class SimulationResult(BaseModel):
    strategy_id: str
    action_name: str
    blast_radius_score: float = Field(ge=0.0, le=100.0)
    containment_efficacy: float = Field(ge=0.0, le=100.0)
    service_disruption_risk: str
    estimated_downtime_minutes: int
    affected_nodes: List[str] = Field(default_factory=list)

class CandidateStrategy(BaseModel):
    strategy_id: str
    action_name: str
    action_type: str
    description: str
    target_entity: str
    command_template: str
    simulation: Optional[SimulationResult] = None
    decision_score: Optional[float] = None

class DecisionRecommendation(BaseModel):
    recommended_strategy_id: str
    recommended_action: str
    decision_score: float
    requires_manual_approval: bool
    rationale: str
    ranked_strategies: List[CandidateStrategy]

class IncidentDossier(BaseModel):
    incident_id: str
    timestamp: datetime = Field(default_factory=datetime.utcnow)
    source_ip: str
    destination_ip: str
    destination_port: int
    detection: DetectionResult
    mitre: MitreContext
    bia: BIAAssessment
    decision: DecisionRecommendation
    status: str = "PENDING_REVIEW"
