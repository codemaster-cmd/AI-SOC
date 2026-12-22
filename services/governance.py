"""
Module 9: Human-in-the-Loop Governance & Approval Workflow
-----------------------------------------------------------
Enforces policy-driven approval gates for incident mitigation responses:
- Critical & High: Mandatory analyst approval required before response execution.
- Medium: Optional review (queued for analyst review).
- Low & Informational: Automatic simulated execution.

CRITICAL EXECUTION GATE:
    For Critical and High incidents, the system MUST NOT mark the response as
    executed (is_executed=False, execution_status="PENDING_APPROVAL") until an
    authorized SOC analyst explicitly approves or modifies it.

SAFETY GUARANTEE:
    All mitigation executions remain strictly simulated (SIMULATED_ONLY).
    Zero real operating system, firewall, or account commands are executed.

IMMUTABLE AUDIT TRAIL:
    Every analyst approval, rejection, modification, and execution attempt is
    permanently recorded in the application's audit_logs database collection.
"""

from typing import Dict, Any, List, Optional, Tuple
from datetime import datetime, timezone
import uuid
from pydantic import BaseModel, Field
from backend.database.incident_service import IncidentService
from backend.database.connection import db_manager
from services.response_strategy import get_strategy_generator
from src.common.logger import get_logger

logger = get_logger("GovernanceEngine")

class ApprovalPolicy:
    """Encapsulates Human-in-the-Loop policy rules based on incident severity."""
    MANDATORY_APPROVAL_SEVERITIES = {"CRITICAL", "HIGH"}
    OPTIONAL_REVIEW_SEVERITIES = {"MEDIUM"}
    AUTOMATIC_EXECUTION_SEVERITIES = {"LOW", "INFORMATIONAL"}

    @classmethod
    def requires_approval(cls, severity: str) -> bool:
        """Returns True if incident severity mandates explicit human analyst approval."""
        return severity.upper() in cls.MANDATORY_APPROVAL_SEVERITIES

    @classmethod
    def is_automatic_execution(cls, severity: str) -> bool:
        """Returns True if incident severity qualifies for automatic simulated execution."""
        return severity.upper() in cls.AUTOMATIC_EXECUTION_SEVERITIES

    @classmethod
    def get_initial_states(cls, severity: str) -> Tuple[str, str, bool]:
        """
        Determines initial (approval_status, execution_status, is_executed)
        for a newly analyzed incident.
        """
        sev = severity.upper()
        if sev in cls.MANDATORY_APPROVAL_SEVERITIES:
            # Critical & High: Must NOT be executed until analyst approves
            return "PENDING_REVIEW", "PENDING_APPROVAL", False
        elif sev in cls.OPTIONAL_REVIEW_SEVERITIES:
            # Medium: Queued for optional review, pending execution
            return "PENDING_REVIEW", "PENDING_APPROVAL", False
        else:
            # Low & Informational: Automatic simulated execution
            return "AUTO_RESOLVED", "EXECUTED_SIMULATED", True

class AnalystDecisionRecord(BaseModel):
    """
    Immutable audit record capturing human analyst decision metadata.
    Stored permanently in MongoDB for compliance and governance review.
    """
    decision_id: str = Field(default_factory=lambda: f"DEC-{uuid.uuid4().hex[:12]}")
    incident_id: str
    original_recommendation: Optional[Dict[str, Any]] = None
    analyst_decision: str = Field(..., description="APPROVED, REJECTED, MODIFIED, or AUTO_EXECUTED")
    modified_response: Optional[Dict[str, Any]] = None
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    analyst_identifier: str = "soc_analyst_1"
    model_version: str = "xgboost_v1.0"
    decision_score: Optional[float] = None
    justification: Optional[str] = None
    execution_mode: str = "SIMULATED_ONLY"
    is_real_action: bool = False
    disclaimer: str = (
        "ACADEMIC PROTOTYPE NOTICE: Response mitigation is simulated only. "
        "No live firewall or account modifications were executed."
    )

class GovernanceEngine:
    """
    Orchestrates the Human-in-the-Loop approval lifecycle, validates execution gates,
    and maintains immutable audit records in MongoDB.
    """

    @staticmethod
    def approve_incident(
        incident_id: str,
        analyst_id: str = "soc_analyst_1",
        notes: Optional[str] = None
    ) -> Tuple[bool, str, Optional[Dict[str, Any]], Optional[Dict[str, Any]]]:
        """
        Analyst approves the recommended response strategy.
        Transitions incident to APPROVED and execution_status to EXECUTED_SIMULATED.
        Writes immutable decision audit log.
        """
        incident = IncidentService.get_incident_by_id(incident_id)
        if incident is None:
            return False, f"Incident '{incident_id}' not found.", None, None

        rec = incident.get("recommended_response") or {}
        now_str = datetime.now(timezone.utc).isoformat()

        # Build immutable decision record
        decision = AnalystDecisionRecord(
            incident_id=incident_id,
            original_recommendation=rec,
            analyst_decision="APPROVED",
            modified_response=None,
            timestamp=now_str,
            analyst_identifier=analyst_id,
            model_version=incident.get("model_version", "xgboost_v1.0"),
            decision_score=incident.get("decision_score"),
            justification=notes or "Recommended mitigation strategy approved by SOC analyst.",
            execution_mode="SIMULATED_ONLY",
            is_real_action=False
        )

        decision_dict = decision.model_dump()

        # Update Incident in MongoDB
        col = db_manager.get_collection(db_manager.COLLECTIONS["INCIDENTS"])
        update_fields = {
            "approval_status": "APPROVED",
            "execution_status": "EXECUTED_SIMULATED",
            "is_executed": True,
            "analyst_decision": decision_dict,
            "analyst_notes": notes or "Approved by analyst.",
            "updated_at": now_str
        }

        if col is not None:
            col.update_one({"incident_id": incident_id}, {"$set": update_fields})
        IncidentService.update_in_memory_incident(incident_id, update_fields)

        model_version = incident.get("model_version", "xgboost_v1.0")

        # Append to immutable audit log collection: Analyst Approval
        IncidentService.log_audit(
            action="ANALYST_APPROVAL",
            event_type="ANALYST_APPROVAL",
            actor=analyst_id,
            incident_id=incident_id,
            model_version=model_version,
            decision_info=decision_dict
        )

        # Append to immutable audit log collection: Simulated Response Completed
        IncidentService.log_audit(
            action="SIMULATED_RESPONSE_COMPLETED",
            event_type="SIMULATED_RESPONSE_COMPLETED",
            actor=analyst_id,
            incident_id=incident_id,
            model_version=model_version,
            decision_info={
                "incident_id": incident_id,
                "trigger": "ANALYST_APPROVAL",
                "strategy_id": rec.get("strategy_id"),
                "strategy_name": rec.get("strategy_name") or rec.get("name"),
                "simulated_command": rec.get("simulated_command"),
                "decision_score": incident.get("decision_score"),
                "model_version": model_version,
                "execution_mode": "SIMULATED_ONLY",
                "is_real_action": False
            }
        )

        logger.info(
            f"[GOVERNANCE] Incident '{incident_id}' APPROVED by '{analyst_id}'. "
            f"Simulated execution enabled for strategy '{rec.get('strategy_id', 'UNKNOWN')}'."
        )

        return True, f"Incident '{incident_id}' approved successfully. Response simulated.", update_fields, decision_dict

    @staticmethod
    def reject_incident(
        incident_id: str,
        analyst_id: str = "soc_analyst_1",
        reason: str = "False positive or operational exception",
        notes: Optional[str] = None
    ) -> Tuple[bool, str, Optional[Dict[str, Any]], Optional[Dict[str, Any]]]:
        """
        Analyst rejects the recommended response strategy.
        Transitions incident to REJECTED and execution_status to NOT_EXECUTED.
        Writes immutable decision audit log.
        """
        incident = IncidentService.get_incident_by_id(incident_id)
        if incident is None:
            return False, f"Incident '{incident_id}' not found.", None, None

        rec = incident.get("recommended_response") or {}
        now_str = datetime.now(timezone.utc).isoformat()

        decision = AnalystDecisionRecord(
            incident_id=incident_id,
            original_recommendation=rec,
            analyst_decision="REJECTED",
            modified_response=None,
            timestamp=now_str,
            analyst_identifier=analyst_id,
            model_version=incident.get("model_version", "xgboost_v1.0"),
            decision_score=incident.get("decision_score"),
            justification=f"Rejection Reason: {reason}. Notes: {notes or 'None'}",
            execution_mode="SIMULATED_ONLY",
            is_real_action=False
        )

        decision_dict = decision.model_dump()

        col = db_manager.get_collection(db_manager.COLLECTIONS["INCIDENTS"])
        update_fields = {
            "approval_status": "REJECTED",
            "execution_status": "NOT_EXECUTED",
            "is_executed": False,
            "analyst_decision": decision_dict,
            "analyst_notes": f"Rejected by {analyst_id}: {reason}",
            "updated_at": now_str
        }

        if col is not None:
            col.update_one({"incident_id": incident_id}, {"$set": update_fields})
        IncidentService.update_in_memory_incident(incident_id, update_fields)

        IncidentService.log_audit(
            action="ANALYST_REJECTION",
            event_type="ANALYST_REJECTION",
            actor=analyst_id,
            incident_id=incident_id,
            model_version=incident.get("model_version", "xgboost_v1.0"),
            decision_info=decision_dict
        )

        logger.info(
            f"[GOVERNANCE] Incident '{incident_id}' REJECTED by '{analyst_id}'. Reason: {reason}."
        )

        return True, f"Incident '{incident_id}' rejected. Response execution canceled.", update_fields, decision_dict

    @staticmethod
    def modify_incident(
        incident_id: str,
        analyst_id: str = "soc_analyst_1",
        selected_strategy_id: Optional[str] = None,
        custom_command: Optional[str] = None,
        justification: str = "Analyst modified response parameters.",
        custom_parameters: Optional[Dict[str, Any]] = None
    ) -> Tuple[bool, str, Optional[Dict[str, Any]], Optional[Dict[str, Any]]]:
        """
        Analyst modifies the response strategy (selecting alternative candidate or custom command).
        Transitions incident to MODIFIED_AND_APPROVED and execution_status to EXECUTED_SIMULATED.
        Writes immutable decision audit log.
        """
        incident = IncidentService.get_incident_by_id(incident_id)
        if incident is None:
            return False, f"Incident '{incident_id}' not found.", None, None

        original_rec = incident.get("recommended_response") or {}
        now_str = datetime.now(timezone.utc).isoformat()

        # Build modified response structure
        modified_response = {}
        strat_generator = get_strategy_generator()

        # Check candidate_responses in incident
        candidates = incident.get("candidate_responses") or []
        found_candidate = None
        if selected_strategy_id:
            for c in candidates:
                if c.get("strategy_id") == selected_strategy_id:
                    found_candidate = c.copy()
                    break

            if found_candidate is None:
                lib_strat = strat_generator.get_strategy_by_id(selected_strategy_id)
                if lib_strat:
                    found_candidate = lib_strat.model_dump()

        if found_candidate:
            modified_response = found_candidate
        elif original_rec:
            modified_response = original_rec.copy()
        else:
            modified_response = {
                "strategy_id": selected_strategy_id or "STRAT-CUSTOM-MODIFIED",
                "name": "Analyst Custom Modified Strategy",
                "action_type": "CUSTOM_MODIFIED",
                "execution_mode": "SIMULATED_ONLY",
                "is_real_action": False
            }

        # Apply custom command or parameters if supplied
        if custom_command:
            modified_response["simulated_command"] = custom_command
        if custom_parameters:
            modified_response["custom_parameters"] = custom_parameters

        modified_response["is_analyst_modified"] = True
        modified_response["modified_by"] = analyst_id
        modified_response["modification_timestamp"] = now_str

        decision = AnalystDecisionRecord(
            incident_id=incident_id,
            original_recommendation=original_rec,
            analyst_decision="MODIFIED",
            modified_response=modified_response,
            timestamp=now_str,
            analyst_identifier=analyst_id,
            model_version=incident.get("model_version", "xgboost_v1.0"),
            decision_score=incident.get("decision_score"),
            justification=justification,
            execution_mode="SIMULATED_ONLY",
            is_real_action=False
        )

        decision_dict = decision.model_dump()

        col = db_manager.get_collection(db_manager.COLLECTIONS["INCIDENTS"])
        update_fields = {
            "approval_status": "MODIFIED_AND_APPROVED",
            "execution_status": "EXECUTED_SIMULATED",
            "is_executed": True,
            "modified_response": modified_response,
            "analyst_decision": decision_dict,
            "analyst_notes": f"Modified by {analyst_id}: {justification}",
            "updated_at": now_str
        }

        if col is not None:
            col.update_one({"incident_id": incident_id}, {"$set": update_fields})
        IncidentService.update_in_memory_incident(incident_id, update_fields)

        model_version = incident.get("model_version", "xgboost_v1.0")

        IncidentService.log_audit(
            action="ANALYST_MODIFICATION",
            event_type="ANALYST_MODIFICATION",
            actor=analyst_id,
            incident_id=incident_id,
            model_version=model_version,
            decision_info=decision_dict
        )

        IncidentService.log_audit(
            action="SIMULATED_RESPONSE_COMPLETED",
            event_type="SIMULATED_RESPONSE_COMPLETED",
            actor=analyst_id,
            incident_id=incident_id,
            model_version=model_version,
            decision_info={
                "incident_id": incident_id,
                "trigger": "ANALYST_MODIFICATION",
                "strategy_id": modified_response.get("strategy_id"),
                "strategy_name": modified_response.get("strategy_name") or modified_response.get("name"),
                "simulated_command": modified_response.get("simulated_command"),
                "decision_score": incident.get("decision_score"),
                "model_version": model_version,
                "execution_mode": "SIMULATED_ONLY",
                "is_real_action": False
            }
        )

        logger.info(
            f"[GOVERNANCE] Incident '{incident_id}' MODIFIED by '{analyst_id}'. "
            f"Strategy modified to '{modified_response.get('strategy_id')}'."
        )

        return True, f"Incident '{incident_id}' modified and approved. Response simulated.", update_fields, decision_dict

    @staticmethod
    def attempt_execution(
        incident_id: str,
        actor: str = "soc_automation_agent"
    ) -> Tuple[bool, int, str, Optional[Dict[str, Any]]]:
        """
        Attempts to execute the mitigation response for an incident.
        ENFORCES THE APPROVAL GATE:
            If incident is CRITICAL or HIGH severity, execution is STRICTLY PROHIBITED
            unless approval_status is APPROVED or MODIFIED_AND_APPROVED.
        Returns:
            Tuple of (success: bool, http_status_code: int, message: str, details: Optional[dict])
        """
        incident = IncidentService.get_incident_by_id(incident_id)
        if incident is None:
            return False, 404, f"Incident '{incident_id}' not found.", None

        severity = (incident.get("severity") or "MEDIUM").upper()
        approval_status = incident.get("approval_status") or "PENDING_REVIEW"

        # Gate 1: Check rejection
        if approval_status == "REJECTED":
            return False, 400, (
                f"Execution denied: Incident '{incident_id}' was REJECTED by an analyst. "
                "Mitigation will not be executed."
            ), None

        # Gate 2: Mandatory Approval Enforcement for Critical / High
        if ApprovalPolicy.requires_approval(severity) and approval_status not in ["APPROVED", "MODIFIED_AND_APPROVED"]:
            # Unauthorized Execution Attempt!
            IncidentService.log_audit(
                action="UNAUTHORIZED_EXECUTION_ATTEMPT",
                event_type="UNAUTHORIZED_EXECUTION_ATTEMPT",
                actor=actor,
                incident_id=incident_id,
                model_version=incident.get("model_version", "xgboost_v1.0"),
                decision_info={
                    "incident_id": incident_id,
                    "severity": severity,
                    "approval_status": approval_status,
                    "reason": "Attempted mitigation execution on Critical/High incident without mandatory analyst approval."
                }
            )
            logger.warning(
                f"[SECURITY GATE VIOLATION] Unauthorized execution attempt on Incident '{incident_id}' "
                f"(Severity: {severity}, Status: {approval_status}) by actor '{actor}'."
            )
            return False, 403, (
                f"Unauthorized execution attempt: Incident '{incident_id}' has severity '{severity}' "
                "and mandates human analyst approval before response execution can proceed."
            ), None

        # Gate 3: Allowed execution (Approved, Modified, or Low/Informational auto-execution)
        active_response = incident.get("modified_response") or incident.get("recommended_response") or {}
        command = active_response.get("simulated_command", "echo 'Passive monitor'")

        # Mark executed in DB
        now_str = datetime.now(timezone.utc).isoformat()
        col = db_manager.get_collection(db_manager.COLLECTIONS["INCIDENTS"])
        if col is not None:
            col.update_one(
                {"incident_id": incident_id},
                {"$set": {
                    "execution_status": "EXECUTED_SIMULATED",
                    "is_executed": True,
                    "updated_at": now_str
                }}
            )
        IncidentService.update_in_memory_incident(incident_id, {
            "execution_status": "EXECUTED_SIMULATED",
            "is_executed": True,
            "updated_at": now_str
        })

        model_version = incident.get("model_version", "xgboost_v1.0")
        IncidentService.log_audit(
            action="SIMULATED_RESPONSE_COMPLETED",
            event_type="SIMULATED_RESPONSE_COMPLETED",
            actor=actor,
            incident_id=incident_id,
            model_version=model_version,
            decision_info={
                "incident_id": incident_id,
                "strategy_id": active_response.get("strategy_id"),
                "strategy_name": active_response.get("strategy_name") or active_response.get("name"),
                "simulated_command": command,
                "model_version": model_version,
                "execution_mode": "SIMULATED_ONLY",
                "is_real_action": False
            }
        )

        return True, 200, f"Simulated mitigation executed successfully for incident '{incident_id}'.", {
            "incident_id": incident_id,
            "strategy": active_response,
            "simulated_command": command,
            "execution_status": "EXECUTED_SIMULATED",
            "is_executed": True,
            "execution_mode": "SIMULATED_ONLY",
            "is_real_action": False
        }

# Global singleton
_governance_engine_instance: Optional[GovernanceEngine] = None

def get_governance_engine() -> GovernanceEngine:
    """Returns the singleton instance of GovernanceEngine."""
    global _governance_engine_instance
    if _governance_engine_instance is None:
        _governance_engine_instance = GovernanceEngine()
    return _governance_engine_instance
