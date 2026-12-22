"""
Incident Database Service Layer
-------------------------------
Provides business logic and CRUD operations for incidents and related audit logs.
Decouples MongoDB driver interactions from FastAPI route handlers.
"""

from datetime import datetime, timezone
from typing import Dict, Any, List, Optional, Union
from backend.database.connection import db_manager
from backend.database.models import IncidentDocument, AuditLogDocument
from src.common.logger import get_logger

logger = get_logger("IncidentService")

# In-memory stores for offline / degraded fallback
_in_memory_incidents: Dict[str, Dict[str, Any]] = {}
_in_memory_audit_logs: List[Dict[str, Any]] = []

def calculate_initial_severity(prediction: str, attack_type: Optional[str], probability: float) -> str:
    """Derives a contextual baseline severity for the incident."""
    if prediction == "Benign" or attack_type == "BENIGN":
        return "INFORMATIONAL"
    if attack_type == "Botnet" or probability >= 0.98:
        return "CRITICAL"
    if attack_type in ["DoS", "BruteForce"] or probability >= 0.85:
        return "HIGH"
    if attack_type == "PortScan" or probability >= 0.60:
        return "MEDIUM"
    return "LOW"

class IncidentService:
    """Service layer managing persistence for incidents and audit logs."""

    @staticmethod
    def insert_incident(data: Union[IncidentDocument, Dict[str, Any]]) -> Optional[str]:
        """
        Inserts a new incident document and automatically writes an audit log.
        Returns the inserted incident_id or None if DB is unreachable.
        """
        # Convert to dictionary if Pydantic model
        if isinstance(data, IncidentDocument):
            doc = data.model_dump()
        else:
            # Ensure severity is present
            if "severity" not in data:
                data["severity"] = calculate_initial_severity(
                    data.get("prediction", "Malicious"),
                    data.get("attack_type") or data.get("attack_category"),
                    data.get("attack_probability", 0.5)
                )
            doc = data.copy()

        now_str = datetime.now(timezone.utc).isoformat()
        doc.setdefault("created_at", now_str)
        doc.setdefault("updated_at", now_str)
        incident_id = doc.get("incident_id")

        col = db_manager.get_collection(db_manager.COLLECTIONS["INCIDENTS"])
        if col is None:
            logger.warning("MongoDB unavailable: Incident could not be persisted.")
            return None

        try:
            col.insert_one(doc)
            incident_id = doc.get("incident_id")
            logger.info(f"Persisted Incident '{incident_id}' to MongoDB (Status: {doc.get('approval_status')}).")
        except Exception as e:
            logger.error(f"Failed to insert incident into MongoDB: {e}")
            return None

        # Write Audit Log for incident creation
        IncidentService.log_audit(
            action="INCIDENT_CREATED",
            event_type="INCIDENT_CREATED",
            actor="detection_pipeline",
            incident_id=incident_id,
            model_version=doc.get("model_version", "xgboost_v1.0"),
            details={
                "incident_id": incident_id,
                "prediction": doc.get("prediction"),
                "attack_type": doc.get("attack_type"),
                "probability": doc.get("attack_probability"),
                "severity": doc.get("severity"),
                "approval_status": doc.get("approval_status"),
                "risk_score": doc.get("risk_score"),
                "priority_tier": doc.get("priority_tier")
            }
        )
        return incident_id

    @staticmethod
    def get_incidents(
        status: Optional[str] = None,
        severity: Optional[str] = None,
        limit: int = 50,
        skip: int = 0
    ) -> List[Dict[str, Any]]:
        """Retrieves a paginated list of incidents with optional filtering."""
        col = db_manager.get_collection(db_manager.COLLECTIONS["INCIDENTS"])
        if col is None:
            logger.warning("MongoDB unavailable: Unable to retrieve incidents.")
            return []

        query = {}
        if status:
            query["approval_status"] = status.upper()
        if severity:
            query["severity"] = severity.upper()

        try:
            cursor = col.find(query, {"_id": 0}).sort("timestamp", -1).skip(skip).limit(limit)
            incidents = list(cursor)
            logger.info(f"Retrieved {len(incidents)} incident(s) from MongoDB.")
            return incidents
        except Exception as e:
            logger.error(f"Error querying incidents from MongoDB: {e}")
            return []

    @staticmethod
    def get_incident_by_id(incident_id: str) -> Optional[Dict[str, Any]]:
        """Retrieves a single incident by its unique incident_id."""
        col = db_manager.get_collection(db_manager.COLLECTIONS["INCIDENTS"])
        if col is None:
            logger.warning("MongoDB unavailable: Unable to retrieve incident.")
            return None

        try:
            doc = col.find_one({"incident_id": incident_id}, {"_id": 0})
            if doc:
                logger.info(f"Found incident '{incident_id}'.")
            else:
                logger.warning(f"Incident '{incident_id}' not found.")
            return doc
        except Exception as e:
            logger.error(f"Error retrieving incident '{incident_id}': {e}")
            return None

    @staticmethod
    def update_in_memory_incident(incident_id: str, updates: Dict[str, Any]):
        """Updates arbitrary fields in in-memory fallback incident."""
        if incident_id in _in_memory_incidents:
            _in_memory_incidents[incident_id].update(updates)

    @staticmethod
    def update_incident_status(
        incident_id: str,
        new_status: str,
        analyst_notes: Optional[str] = None,
        actor: str = "soc_analyst"
    ) -> bool:
        """
        Updates the approval status and optional analyst notes of an incident.
        Appends an audit log entry.
        """
        col = db_manager.get_collection(db_manager.COLLECTIONS["INCIDENTS"])
        if col is None:
            logger.warning("MongoDB unavailable: Unable to update incident status.")
            return False

        valid_statuses = ["PENDING_REVIEW", "APPROVED", "REJECTED", "AUTO_RESOLVED"]
        normalized_status = new_status.upper()
        if normalized_status not in valid_statuses:
            raise ValueError(f"Invalid status '{new_status}'. Allowed values: {valid_statuses}")

        now_str = datetime.now(timezone.utc).isoformat()
        update_fields = {
            "approval_status": normalized_status,
            "updated_at": now_str
        }
        if analyst_notes is not None:
            update_fields["analyst_notes"] = analyst_notes

        try:
            result = col.update_one(
                {"incident_id": incident_id},
                {"$set": update_fields}
            )
            if result.matched_count > 0:
                logger.info(f"Updated status for Incident '{incident_id}' -> {normalized_status}.")
                # Log audit entry
                IncidentService.log_audit(
                    action="STATUS_UPDATED",
                    actor=actor,
                    details={
                        "incident_id": incident_id,
                        "new_status": normalized_status,
                        "notes": analyst_notes
                    }
                )
                return True
            return False
        except Exception as e:
            logger.error(f"Error updating incident '{incident_id}': {e}")
            return False

    @staticmethod
    def log_audit(
        action: str,
        actor: str = "system",
        details: Optional[Dict[str, Any]] = None,
        incident_id: Optional[str] = None,
        event_type: Optional[str] = None,
        decision_info: Optional[Dict[str, Any]] = None,
        model_version: Optional[str] = None,
        execution_mode: str = "SIMULATED_ONLY"
    ) -> bool:
        """Writes an immutable event entry to the audit_logs collection."""
        col = db_manager.get_collection(db_manager.COLLECTIONS["AUDIT_LOGS"])
        if col is None:
            return False

        resolved_details = details if details is not None else (decision_info or {})
        resolved_decision_info = decision_info if decision_info is not None else resolved_details
        resolved_incident_id = (
            incident_id
            or resolved_details.get("incident_id")
            or resolved_decision_info.get("incident_id")
        )
        resolved_event_type = (event_type or action).upper()
        resolved_model_version = (
            model_version
            or resolved_details.get("model_version")
            or resolved_decision_info.get("model_version")
            or "xgboost_v1.0"
        )

        doc = AuditLogDocument(
            incident_id=resolved_incident_id,
            event_type=resolved_event_type,
            actor=actor,
            action=action,
            decision_info=resolved_decision_info,
            details=resolved_details,
            model_version=resolved_model_version,
            execution_mode=execution_mode
        ).model_dump()

        try:
            col.insert_one(doc)
            return True
        except Exception as e:
            logger.warning(f"Could not write audit log entry: {e}")
            return False

    @staticmethod
    def get_audit_logs(
        limit: int = 100,
        skip: int = 0,
        incident_id: Optional[str] = None,
        event_type: Optional[str] = None,
        actor: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        """Retrieves paginated audit log entries sorted by timestamp descending, with optional filters."""
        col = db_manager.get_collection(db_manager.COLLECTIONS["AUDIT_LOGS"])
        if col is None:
            return []

        query: Dict[str, Any] = {}
        if incident_id:
            query["$or"] = [
                {"incident_id": incident_id},
                {"details.incident_id": incident_id}
            ]
        if event_type:
            et_upper = event_type.upper()
            et_filter = {"$or": [{"event_type": et_upper}, {"action": et_upper}]}
            if "$or" in query:
                query = {"$and": [query, et_filter]}
            else:
                query.update(et_filter)
        if actor:
            query["actor"] = actor

        try:
            cursor = col.find(query, {"_id": 0}).sort("timestamp", -1).skip(skip).limit(limit)
            return list(cursor)
        except Exception as e:
            logger.error(f"Error querying audit logs from MongoDB: {e}")
            return []

    @staticmethod
    def get_incident_lifecycle(incident_id: str) -> List[Dict[str, Any]]:
        """Retrieves all audit log entries for a specific incident in chronological order."""
        col = db_manager.get_collection(db_manager.COLLECTIONS["AUDIT_LOGS"])
        if col is None:
            return []
        try:
            query = {
                "$or": [
                    {"incident_id": incident_id},
                    {"details.incident_id": incident_id}
                ]
            }
            cursor = col.find(query, {"_id": 0}).sort("timestamp", 1)
            return list(cursor)
        except Exception as e:
            logger.error(f"Error querying lifecycle audit logs for '{incident_id}': {e}")
            return []

    @staticmethod
    def get_dashboard_stats() -> Dict[str, Any]:
        """Calculates aggregated metrics, threat distributions, and timelines directly from MongoDB."""
        col = db_manager.get_collection(db_manager.COLLECTIONS["INCIDENTS"])
        if col is None:
            return {
                "total_incidents": 0,
                "malicious_incidents": 0,
                "critical_incidents": 0,
                "high_incidents": 0,
                "medium_incidents": 0,
                "low_incidents": 0,
                "pending_approval": 0,
                "approved_incidents": 0,
                "threat_distribution": {},
                "severity_distribution": {},
                "recent_incidents": [],
                "timeline": []
            }
        try:
            total = col.count_documents({})
            malicious = col.count_documents({"prediction": "Malicious"})
            critical = col.count_documents({"severity": "CRITICAL"})
            high = col.count_documents({"severity": "HIGH"})
            medium = col.count_documents({"severity": "MEDIUM"})
            low = col.count_documents({"severity": {"$in": ["LOW", "INFORMATIONAL"]}})
            pending = col.count_documents({"approval_status": "PENDING_REVIEW"})
            approved = col.count_documents({"approval_status": {"$in": ["APPROVED", "MODIFIED_AND_APPROVED"]}})

            # Threat distribution
            threat_pipeline = [
                {"$group": {"_id": "$attack_type", "count": {"$sum": 1}}},
                {"$sort": {"count": -1}}
            ]
            threat_dist = {}
            for item in col.aggregate(threat_pipeline):
                lbl = item.get("_id") or "Unknown"
                threat_dist[lbl] = item.get("count", 0)

            # Recent 10 incidents
            recent = list(col.find({}, {"_id": 0}).sort("timestamp", -1).limit(10))

            # Timeline aggregation
            timeline_pipeline = [
                {"$project": {"date": {"$substr": ["$timestamp", 0, 10]}, "prediction": 1}},
                {"$group": {
                    "_id": "$date",
                    "count": {"$sum": 1},
                    "malicious": {"$sum": {"$cond": [{"$eq": ["$prediction", "Malicious"]}, 1, 0]}}
                }},
                {"$sort": {"_id": 1}},
                {"$limit": 14}
            ]
            timeline = []
            for item in col.aggregate(timeline_pipeline):
                if item.get("_id"):
                    timeline.append({
                        "date": item["_id"],
                        "total": item.get("count", 0),
                        "malicious": item.get("malicious", 0)
                    })

            return {
                "total_incidents": total,
                "malicious_incidents": malicious,
                "critical_incidents": critical,
                "high_incidents": high,
                "medium_incidents": medium,
                "low_incidents": low,
                "pending_approval": pending,
                "approved_incidents": approved,
                "threat_distribution": threat_dist,
                "severity_distribution": {
                    "CRITICAL": critical,
                    "HIGH": high,
                    "MEDIUM": medium,
                    "LOW": low
                },
                "recent_incidents": recent,
                "timeline": timeline
            }
        except Exception as e:
            logger.error(f"Error computing dashboard stats: {e}")
            return {
                "total_incidents": 0,
                "malicious_incidents": 0,
                "critical_incidents": 0,
                "high_incidents": 0,
                "medium_incidents": 0,
                "low_incidents": 0,
                "pending_approval": 0,
                "approved_incidents": 0,
                "threat_distribution": {},
                "severity_distribution": {},
                "recent_incidents": [],
                "timeline": []
            }
