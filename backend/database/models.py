"""
MongoDB Document Models (Pydantic)
----------------------------------
Defines document structures and validation for the 4 MVP collections:
1. incidents
2. assets
3. analyst_feedback
4. audit_logs
"""

from typing import Dict, Any, List, Optional
import uuid
from pydantic import BaseModel, Field
from datetime import datetime, timezone

class IncidentDocument(BaseModel):
    incident_id: str
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    
    # Source / Destination Information
    source_ip: str
    destination_ip: str
    source_port: Optional[int] = None
    destination_port: int
    protocol: str = "TCP"
    
    # Threat Detection Output
    prediction: str  # "Malicious" or "Benign"
    attack_probability: float = Field(ge=0.0, le=1.0)
    attack_type: Optional[str] = None
    severity: str = "MEDIUM"  # "INFORMATIONAL", "LOW", "MEDIUM", "HIGH", "CRITICAL"
    model_version: str = "xgboost_v1.0"
    top_contributing_features: Optional[Dict[str, float]] = None
    
    # Downstream Extension Fields (Placeholders for upcoming modules)
    mitre_info: Optional[Dict[str, Any]] = None
    risk_score: Optional[float] = None
    business_impact: Optional[Dict[str, Any]] = None
    candidate_responses: Optional[List[Dict[str, Any]]] = None
    recommended_response: Optional[Dict[str, Any]] = None
    decision_score: Optional[float] = None
    
    # Governance & Lifecycle
    approval_status: str = "PENDING_REVIEW"  # PENDING_REVIEW, APPROVED, REJECTED, MODIFIED_AND_APPROVED, AUTO_RESOLVED
    execution_status: str = "PENDING_APPROVAL"  # PENDING_APPROVAL, EXECUTED_SIMULATED, NOT_EXECUTED, EXECUTION_DENIED
    is_executed: bool = False
    modified_response: Optional[Dict[str, Any]] = None
    analyst_decision: Optional[Dict[str, Any]] = None
    analyst_notes: Optional[str] = None
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    updated_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

class AnalystDecisionDocument(BaseModel):
    decision_id: str
    incident_id: str
    original_recommendation: Optional[Dict[str, Any]] = None
    analyst_decision: str  # APPROVED, REJECTED, MODIFIED, AUTO_EXECUTED
    modified_response: Optional[Dict[str, Any]] = None
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    analyst_identifier: str = "soc_analyst_1"
    model_version: str = "xgboost_v1.0"
    decision_score: Optional[float] = None
    justification: Optional[str] = None
    execution_mode: str = "SIMULATED_ONLY"
    is_real_action: bool = False

class AssetDocument(BaseModel):
    ip_address: str
    hostname: str
    asset_type: str = "Server"  # Server, Database, Gateway, Workstation
    criticality: int = Field(default=5, ge=1, le=10)
    environment: str = "Production"  # Production, Staging, Development
    services: List[str] = Field(default_factory=list)
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

class AnalystFeedbackDocument(BaseModel):
    incident_id: str
    analyst_id: str = "soc_analyst_1"
    true_label: str  # e.g., "DoS", "BENIGN"
    feedback_type: str = "TRUE_POSITIVE"  # TRUE_POSITIVE, FALSE_POSITIVE
    notes: Optional[str] = None
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

class AuditLogDocument(BaseModel):
    log_id: str = Field(default_factory=lambda: f"AUD-{uuid.uuid4().hex[:12]}")
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    incident_id: Optional[str] = None
    event_type: str = "SYSTEM_EVENT"  # INCIDENT_CREATED, PREDICTION_GENERATED, RESPONSE_CANDIDATES_GENERATED, SIMULATION_COMPLETED, RECOMMENDATION_GENERATED, ANALYST_APPROVAL, ANALYST_REJECTION, ANALYST_MODIFICATION, SIMULATED_RESPONSE_COMPLETED
    actor: str = "system"
    action: str  # Action identifier or description
    decision_info: Dict[str, Any] = Field(default_factory=dict)
    details: Dict[str, Any] = Field(default_factory=dict)
    model_version: str = "xgboost_v1.0"
    execution_mode: str = "SIMULATED_ONLY"

class UserDocument(BaseModel):
    username: str
    hashed_password: str
    name: str
    role: str = "ANALYST"  # "ADMIN" or "ANALYST"
    analyst_id: str
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

