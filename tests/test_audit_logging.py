"""
Audit Logging & Incident Lifecycle Test Suite
---------------------------------------------
Verifies that every important AI-SOC event produces an immutable audit record
containing:
- timestamp
- incident_id
- event_type
- actor
- action
- decision_info (relevant decision information)
- model_version

Covers all 9 required lifecycle events:
1. INCIDENT_CREATED
2. PREDICTION_GENERATED
3. RESPONSE_CANDIDATES_GENERATED
4. SIMULATION_COMPLETED
5. RECOMMENDATION_GENERATED
6. ANALYST_APPROVAL
7. ANALYST_REJECTION
8. ANALYST_MODIFICATION
9. SIMULATED_RESPONSE_COMPLETED
"""

import json
import uuid
import pytest
from backend.database.models import AuditLogDocument
from backend.database.incident_service import IncidentService
from services.auth_service import create_access_token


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


@pytest.fixture(scope="module")
def auth_headers():
    token = create_access_token({
        "sub": "soc_analyst",
        "role": "ANALYST",
        "analyst_id": "soc_analyst_audit_1"
    })
    return {"Authorization": f"Bearer {token}"}


def _assert_audit_record_fields(record: dict, expected_incident_id: str):
    """Asserts every required field is present on an audit record."""
    assert record.get("timestamp")
    assert record.get("incident_id") == expected_incident_id
    assert record.get("event_type")
    assert record.get("actor")
    assert record.get("action")
    assert isinstance(record.get("decision_info"), dict)
    assert record.get("model_version")


def test_audit_log_document_schema():
    """Verifies AuditLogDocument Pydantic model contains all required fields."""
    doc = AuditLogDocument(
        incident_id="INC-SCHEMA-01",
        event_type="PREDICTION_GENERATED",
        actor="threat_detection_engine",
        action="PREDICTION_GENERATED",
        decision_info={"prediction": "Malicious", "attack_probability": 0.99},
        model_version="xgboost_v1.0"
    ).model_dump()

    assert doc["incident_id"] == "INC-SCHEMA-01"
    assert doc["event_type"] == "PREDICTION_GENERATED"
    assert doc["actor"] == "threat_detection_engine"
    assert doc["action"] == "PREDICTION_GENERATED"
    assert doc["decision_info"]["prediction"] == "Malicious"
    assert doc["model_version"] == "xgboost_v1.0"
    assert "timestamp" in doc
    assert "log_id" in doc


def test_full_approval_lifecycle_audit_events(client, authentic_samples, auth_headers):
    """
    Tests end-to-end DoS incident creation -> ML prediction -> candidates ->
    simulation -> recommendation -> analyst approval -> simulated response completed.
    """
    event_id = f"INC-AUDIT-APP-{uuid.uuid4().hex[:6]}"
    payload = {
        "event_id": event_id,
        "source_ip": "172.16.0.50",
        "destination_ip": "192.168.10.50",
        "destination_port": 80,
        "protocol": "TCP",
        "features": authentic_samples["DoS"],
        "threshold": 0.50
    }
    analyze_res = client.post("/api/v1/logs/analyze", json=payload)
    assert analyze_res.status_code == 200

    # Approve the incident as authenticated analyst
    approve_res = client.post(
        f"/api/v1/incidents/{event_id}/approve",
        json={"analyst_id": "soc_analyst_audit_1", "notes": "Verified DoS attack"},
        headers=auth_headers
    )
    assert approve_res.status_code == 200

    # Query lifecycle endpoint
    lifecycle_res = client.get(f"/api/v1/audit-logs/incident/{event_id}")
    assert lifecycle_res.status_code == 200
    lifecycle_data = lifecycle_res.json()
    assert lifecycle_data["incident_id"] == event_id

    events = lifecycle_data["lifecycle_events"]
    event_types = [e["event_type"] for e in events]

    expected_sequence = [
        "PREDICTION_GENERATED",
        "RESPONSE_CANDIDATES_GENERATED",
        "SIMULATION_COMPLETED",
        "RECOMMENDATION_GENERATED",
        "INCIDENT_CREATED",
        "ANALYST_APPROVAL",
        "SIMULATED_RESPONSE_COMPLETED"
    ]
    for et in expected_sequence:
        assert et in event_types, f"Missing lifecycle event {et} in {event_types}"

    for record in events:
        _assert_audit_record_fields(record, event_id)


def test_rejection_lifecycle_audit_events(client, authentic_samples, auth_headers):
    """Verifies ANALYST_REJECTION is logged and SIMULATED_RESPONSE_COMPLETED is NOT logged."""
    event_id = f"INC-AUDIT-REJ-{uuid.uuid4().hex[:6]}"
    payload = {
        "event_id": event_id,
        "source_ip": "172.16.0.51",
        "destination_ip": "192.168.10.50",
        "destination_port": 80,
        "protocol": "TCP",
        "features": authentic_samples["DoS"],
        "threshold": 0.50
    }
    assert client.post("/api/v1/logs/analyze", json=payload).status_code == 200

    rej_res = client.post(
        f"/api/v1/incidents/{event_id}/reject",
        json={
            "analyst_id": "soc_analyst_audit_2",
            "reason": "Authorized load test",
            "notes": "False positive during stress test"
        },
        headers=auth_headers
    )
    assert rej_res.status_code == 200

    lifecycle_res = client.get(f"/api/v1/audit-logs/incident/{event_id}")
    assert lifecycle_res.status_code == 200
    events = lifecycle_res.json()["lifecycle_events"]
    event_types = [e["event_type"] for e in events]

    assert "ANALYST_REJECTION" in event_types
    assert "SIMULATED_RESPONSE_COMPLETED" not in event_types
    for record in events:
        _assert_audit_record_fields(record, event_id)


def test_modification_lifecycle_audit_events(client, authentic_samples, auth_headers):
    """Verifies ANALYST_MODIFICATION and SIMULATED_RESPONSE_COMPLETED are logged."""
    event_id = f"INC-AUDIT-MOD-{uuid.uuid4().hex[:6]}"
    payload = {
        "event_id": event_id,
        "source_ip": "172.16.0.52",
        "destination_ip": "192.168.10.50",
        "destination_port": 80,
        "protocol": "TCP",
        "features": authentic_samples["DoS"],
        "threshold": 0.50
    }
    assert client.post("/api/v1/logs/analyze", json=payload).status_code == 200

    mod_res = client.post(
        f"/api/v1/incidents/{event_id}/modify",
        json={
            "analyst_id": "soc_analyst_audit_3",
            "selected_strategy_id": "STRAT-RATE-LIMIT",
            "custom_command": "iptables -A INPUT -s 172.16.0.52 -m limit --limit 10/s -j ACCEPT",
            "justification": "Prefer rate limiting over hard block"
        },
        headers=auth_headers
    )
    assert mod_res.status_code == 200

    lifecycle_res = client.get(f"/api/v1/audit-logs/incident/{event_id}")
    assert lifecycle_res.status_code == 200
    events = lifecycle_res.json()["lifecycle_events"]
    event_types = [e["event_type"] for e in events]

    assert "ANALYST_MODIFICATION" in event_types
    assert "SIMULATED_RESPONSE_COMPLETED" in event_types
    for record in events:
        _assert_audit_record_fields(record, event_id)


def test_low_severity_automatic_lifecycle_audit_events(client, authentic_samples):
    """Verifies benign/low severity events automatically emit SIMULATED_RESPONSE_COMPLETED."""
    event_id = f"INC-AUDIT-AUTO-{uuid.uuid4().hex[:6]}"
    payload = {
        "event_id": event_id,
        "source_ip": "10.0.0.25",
        "destination_ip": "192.168.10.50",
        "destination_port": 443,
        "protocol": "TCP",
        "features": authentic_samples["BENIGN"],
        "threshold": 0.50
    }
    assert client.post("/api/v1/logs/analyze", json=payload).status_code == 200

    lifecycle_res = client.get(f"/api/v1/audit-logs/incident/{event_id}")
    assert lifecycle_res.status_code == 200
    events = lifecycle_res.json()["lifecycle_events"]
    event_types = [e["event_type"] for e in events]

    assert "PREDICTION_GENERATED" in event_types
    assert "RESPONSE_CANDIDATES_GENERATED" in event_types
    assert "SIMULATION_COMPLETED" in event_types
    assert "RECOMMENDATION_GENERATED" in event_types
    assert "INCIDENT_CREATED" in event_types
    assert "SIMULATED_RESPONSE_COMPLETED" in event_types


def test_audit_logs_filtering_endpoint(client, authentic_samples):
    """Verifies GET /api/v1/audit-logs supports filtering by incident_id and event_type."""
    event_id = f"INC-AUDIT-FILT-{uuid.uuid4().hex[:6]}"
    payload = {
        "event_id": event_id,
        "source_ip": "172.16.0.55",
        "destination_ip": "192.168.10.50",
        "destination_port": 80,
        "protocol": "TCP",
        "features": authentic_samples["DoS"],
        "threshold": 0.50
    }
    assert client.post("/api/v1/logs/analyze", json=payload).status_code == 200

    res = client.get(f"/api/v1/audit-logs?incident_id={event_id}&event_type=SIMULATION_COMPLETED")
    assert res.status_code == 200
    logs = res.json()
    assert len(logs) == 1
    assert logs[0]["incident_id"] == event_id
    assert logs[0]["event_type"] == "SIMULATION_COMPLETED"
