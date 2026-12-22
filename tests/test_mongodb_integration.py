"""
MongoDB Integration & Incident Management Test Suite
-----------------------------------------------------
Tests:
- Database connection lifecycle
- MVP collections (incidents, assets, analyst_feedback, audit_logs)
- IncidentService CRUD operations
- Incident REST endpoints:
  - GET /api/v1/incidents
  - GET /api/v1/incidents/{incident_id}
  - PATCH /api/v1/incidents/{incident_id}/status
- End-to-end telemetry analysis with persistence
- Graceful offline fallback when database is unreachable
"""

import json
import uuid
from datetime import datetime, timezone
import pytest
from unittest.mock import patch
from fastapi.testclient import TestClient
from backend.main import app
from backend.database.connection import db_manager
from backend.database.incident_service import IncidentService, calculate_initial_severity
from backend.database.models import (
    IncidentDocument,
    AssetDocument,
    AnalystFeedbackDocument,
    AuditLogDocument
)

@pytest.fixture(scope="module")
def client():
    with TestClient(app) as test_client:
        yield test_client

@pytest.fixture(scope="module")
def authentic_samples():
    with open("data/samples/sample_events.json", "r") as f:
        events = json.load(f)
    samples = {}
    for ev in events:
        lbl = ev.get("Label")
        if lbl not in samples:
            samples[lbl] = {k: v for k, v in ev.items() if k != "Label"}
    return samples

# ----------------------------------------------------------------------
# 1. Pydantic Document Validation Tests
# ----------------------------------------------------------------------
def test_document_models_validation():
    # Incident Document
    inc = IncidentDocument(
        incident_id="INC-TEST-001",
        source_ip="192.168.1.10",
        destination_ip="10.0.0.5",
        destination_port=80,
        prediction="Malicious",
        attack_probability=0.985,
        attack_type="DoS",
        severity="HIGH"
    )
    assert inc.incident_id == "INC-TEST-001"
    assert inc.approval_status == "PENDING_REVIEW"
    assert inc.mitre_info is None
    assert inc.risk_score is None

    # Asset Document
    asset = AssetDocument(
        ip_address="10.0.0.5",
        hostname="web-prod-01",
        asset_type="Server",
        criticality=9
    )
    assert asset.ip_address == "10.0.0.5"
    assert asset.criticality == 9

    # Analyst Feedback Document
    fb = AnalystFeedbackDocument(
        incident_id="INC-TEST-001",
        analyst_id="analyst_alice",
        true_label="DoS",
        feedback_type="TRUE_POSITIVE"
    )
    assert fb.feedback_type == "TRUE_POSITIVE"

    # Audit Log Document
    audit = AuditLogDocument(
        action="INCIDENT_RESOLVED",
        actor="analyst_alice",
        details={"incident_id": "INC-TEST-001"}
    )
    assert audit.action == "INCIDENT_RESOLVED"

# ----------------------------------------------------------------------
# 2. Database Service Layer Tests
# ----------------------------------------------------------------------
def test_incident_service_crud_lifecycle():
    # Ensure MongoDB is connected
    connected = db_manager.connect()
    if not connected:
        pytest.skip("MongoDB service not available on host; skipping live DB test.")

    test_id = f"test-inc-{uuid.uuid4().hex[:8]}"
    now_iso = datetime.now(timezone.utc).isoformat()
    sample_doc = {
        "incident_id": test_id,
        "timestamp": now_iso,
        "source_ip": "172.16.0.4",
        "destination_ip": "192.168.10.50",
        "destination_port": 80,
        "protocol": "TCP",
        "prediction": "Malicious",
        "attack_probability": 0.954,
        "attack_type": "DoS",
        "severity": "HIGH",
        "approval_status": "PENDING_REVIEW"
    }

    # 1. Insert
    inserted_id = IncidentService.insert_incident(sample_doc)
    assert inserted_id == test_id

    # 2. Retrieve by ID
    retrieved = IncidentService.get_incident_by_id(test_id)
    assert retrieved is not None
    assert retrieved["incident_id"] == test_id
    assert retrieved["severity"] == "HIGH"
    assert retrieved["approval_status"] == "PENDING_REVIEW"

    # 3. Update status
    updated = IncidentService.update_incident_status(
        incident_id=test_id,
        new_status="APPROVED",
        analyst_notes="Verified via traffic capture.",
        actor="senior_soc_analyst"
    )
    assert updated is True

    # 4. Verify updated status
    retrieved_after_update = IncidentService.get_incident_by_id(test_id)
    assert retrieved_after_update["approval_status"] == "APPROVED"
    assert retrieved_after_update["analyst_notes"] == "Verified via traffic capture."

    # 5. Retrieve list with filter
    incidents = IncidentService.get_incidents(status="APPROVED", limit=100)
    matching = [i for i in incidents if i["incident_id"] == test_id]
    assert len(matching) == 1

# ----------------------------------------------------------------------
# 3. Incident API Endpoints Tests
# ----------------------------------------------------------------------
def test_api_list_incidents(client):
    response = client.get("/api/v1/incidents?limit=5")
    assert response.status_code == 200
    data = response.json()
    assert isinstance(data, list)

def test_api_list_incidents_invalid_filter(client):
    response = client.get("/api/v1/incidents?status=INVALID_STATUS")
    assert response.status_code == 400
    assert "invalid status" in response.json()["detail"].lower()

def test_api_get_incident_not_found(client):
    response = client.get("/api/v1/incidents/nonexistent_id_999999")
    assert response.status_code == 404
    assert "not found" in response.json()["detail"].lower()

def test_api_update_incident_status_flow(client):
    if not db_manager.is_connected():
        pytest.skip("MongoDB not connected.")

    # Create a test incident directly via service
    test_id = f"api-inc-{uuid.uuid4().hex[:8]}"
    IncidentService.insert_incident({
        "incident_id": test_id,
        "timestamp": "2026-09-18T10:00:00Z",
        "source_ip": "1.2.3.4",
        "destination_ip": "10.0.0.1",
        "destination_port": 443,
        "prediction": "Malicious",
        "attack_probability": 0.88,
        "attack_type": "BruteForce",
        "severity": "HIGH",
        "approval_status": "PENDING_REVIEW"
    })

    # Test status update via PATCH endpoint
    update_payload = {
        "status": "APPROVED",
        "analyst_notes": "Confirmed malicious brute-force attempt.",
        "actor": "analyst_john"
    }
    response = client.patch(f"/api/v1/incidents/{test_id}/status", json=update_payload)
    assert response.status_code == 200
    res_data = response.json()
    assert res_data["incident_id"] == test_id
    assert res_data["new_status"] == "APPROVED"
    assert res_data["updated"] is True

    # Fetch and verify update took effect
    get_res = client.get(f"/api/v1/incidents/{test_id}")
    assert get_res.status_code == 200
    assert get_res.json()["approval_status"] == "APPROVED"
    assert get_res.json()["analyst_notes"] == "Confirmed malicious brute-force attempt."

def test_api_update_incident_invalid_status(client):
    payload = {"status": "NOT_A_REAL_STATUS"}
    response = client.patch("/api/v1/incidents/any-id/status", json=payload)
    assert response.status_code == 400

# ----------------------------------------------------------------------
# 4. End-to-End Log Analysis with Database Persistence
# ----------------------------------------------------------------------
def test_logs_analyze_persists_to_mongodb(client, authentic_samples):
    if not db_manager.is_connected():
        pytest.skip("MongoDB not connected.")

    unique_event_id = f"e2e-event-{uuid.uuid4().hex[:8]}"
    payload = {
        "event_id": unique_event_id,
        "source_ip": "172.16.0.4",
        "destination_ip": "192.168.10.50",
        "destination_port": 80,
        "protocol": "TCP",
        "features": authentic_samples["DoS"],
        "threshold": 0.50
    }

    # Execute analysis endpoint
    response = client.post("/api/v1/logs/analyze", json=payload)
    assert response.status_code == 200
    res_data = response.json()

    assert res_data["event_id"] == unique_event_id
    assert res_data["prediction"] == "Malicious"
    assert res_data["severity"] in ["HIGH", "CRITICAL"]
    assert res_data["persisted"] is True

    # Directly verify in MongoDB via IncidentService
    persisted_inc = IncidentService.get_incident_by_id(unique_event_id)
    assert persisted_inc is not None
    assert persisted_inc["incident_id"] == unique_event_id
    assert persisted_inc["source_ip"] == "172.16.0.4"
    assert persisted_inc["destination_ip"] == "192.168.10.50"
    assert persisted_inc["destination_port"] == 80
    assert persisted_inc["attack_type"] == "DoS"
    assert persisted_inc["approval_status"] == "PENDING_REVIEW"

# ----------------------------------------------------------------------
# 5. Graceful Degradation / Offline DB Fallback
# ----------------------------------------------------------------------
def test_incident_service_graceful_offline_fallback():
    # Simulate DB disconnection by mocking get_collection to return None
    with patch.object(db_manager, "get_collection", return_value=None):
        inserted = IncidentService.insert_incident({"incident_id": "offline-1"})
        assert inserted is None

        retrieved = IncidentService.get_incident_by_id("offline-1")
        assert retrieved is None

        incidents_list = IncidentService.get_incidents()
        assert incidents_list == []

        status_update = IncidentService.update_incident_status("offline-1", "APPROVED")
        assert status_update is False

def test_logs_analyze_when_db_offline(client, authentic_samples):
    # Simulate DB failure during log analysis
    with patch.object(IncidentService, "insert_incident", return_value=None):
        payload = {
            "source_ip": "192.168.1.55",
            "destination_ip": "10.0.0.10",
            "destination_port": 80,
            "protocol": "TCP",
            "features": authentic_samples["BENIGN"]
        }
        response = client.post("/api/v1/logs/analyze", json=payload)
        assert response.status_code == 200
        data = response.json()
        assert data["prediction"] == "Benign"
        assert data["persisted"] is False
