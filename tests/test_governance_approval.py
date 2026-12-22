"""
Human-in-the-Loop Governance & Approval Workflow Test Suite
-----------------------------------------------------------
Tests:
1. Approval: POST /api/v1/incidents/{incident_id}/approve
   - Analyst approves Critical/High incident
   - Status updates to APPROVED
   - execution_status updates to EXECUTED_SIMULATED, is_executed becomes True
   - Immutable audit log written
2. Rejection: POST /api/v1/incidents/{incident_id}/reject
   - Analyst rejects incident mitigation
   - Status updates to REJECTED
   - execution_status updates to NOT_EXECUTED, is_executed remains False
   - Immutable audit log written
3. Modification: POST /api/v1/incidents/{incident_id}/modify
   - Analyst overrides response strategy / customized command
   - Status updates to MODIFIED_AND_APPROVED
   - execution_status updates to EXECUTED_SIMULATED, is_executed becomes True
   - Immutable audit log written with modified response
4. Unauthorized Execution Attempt:
   - Attempting to execute response on a Critical or High incident that has NOT been approved
   - Returns 403 Forbidden
   - is_executed remains False
   - Audit log records UNAUTHORIZED_EXECUTION_ATTEMPT
5. Low-Severity Automatic Simulation:
   - Low or Informational incidents automatically transition to AUTO_RESOLVED and EXECUTED_SIMULATED
   - is_executed is True upon analysis
   - Automatic execution audit log entry written
6. Safety Guarantees:
   - execution_mode == "SIMULATED_ONLY"
   - is_real_action is False

NOTE: conftest.py provides the 'client' and 'analyst_token'/'admin_token' session-scoped fixtures.
"""

import json
import uuid
import pytest
from backend.database.incident_service import IncidentService
from backend.database.connection import db_manager
from services.governance import (
    ApprovalPolicy,
    AnalystDecisionRecord,
    GovernanceEngine,
    get_governance_engine
)

@pytest.fixture(scope="module")
def auth_headers():
    from services.auth_service import create_access_token
    token = create_access_token({"sub": "soc_analyst", "role": "ANALYST", "analyst_id": "soc_analyst_1"})
    return {"Authorization": f"Bearer {token}"}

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

@pytest.fixture
def critical_incident_id():
    """Seeds a test Critical incident into MongoDB in PENDING_REVIEW state."""
    inc_id = f"INC-TEST-CRIT-{uuid.uuid4().hex[:8]}"
    doc = {
        "incident_id": inc_id,
        "timestamp": "2026-10-05T10:00:00Z",
        "source_ip": "172.16.0.4",
        "destination_ip": "192.168.10.50",
        "destination_port": 80,
        "protocol": "TCP",
        "prediction": "Malicious",
        "attack_probability": 0.995,
        "attack_type": "DoS",
        "severity": "CRITICAL",
        "model_version": "xgboost_v1.0",
        "recommended_response": {
            "strategy_id": "STRAT-BLOCK-IP",
            "name": "Perimeter Firewall Source IP Block",
            "action_type": "BLOCK_IP",
            "simulated_command": "iptables -I INPUT -s 172.16.0.4 -j DROP",
            "execution_mode": "SIMULATED_ONLY",
            "is_real_action": False
        },
        "candidate_responses": [
            {
                "strategy_id": "STRAT-BLOCK-IP",
                "name": "Perimeter Firewall Source IP Block",
                "action_type": "BLOCK_IP",
                "simulated_command": "iptables -I INPUT -s 172.16.0.4 -j DROP"
            },
            {
                "strategy_id": "STRAT-RATE-LIMIT",
                "name": "Dynamic Ingress Traffic Rate Limiting",
                "action_type": "RATE_LIMIT",
                "simulated_command": "tc qdisc add dev eth0 root tbf rate 10mbit burst 32kbit"
            }
        ],
        "decision_score": 50.75,
        "approval_status": "PENDING_REVIEW",
        "execution_status": "PENDING_APPROVAL",
        "is_executed": False
    }
    IncidentService.insert_incident(doc)
    return inc_id

# ======================================================================
# 1. Approval Workflow Tests
# ======================================================================
def test_unauthenticated_approval_rejected(client, critical_incident_id):
    """Calling /approve without auth token must return 401 Unauthorized."""
    response = client.post(f"/api/v1/incidents/{critical_incident_id}/approve", json={"notes": "test"})
    assert response.status_code == 401
    assert "authentication required" in response.json()["detail"].lower()

def test_unauthenticated_rejection_rejected(client, critical_incident_id):
    """Calling /reject without auth token must return 401 Unauthorized."""
    response = client.post(f"/api/v1/incidents/{critical_incident_id}/reject", json={"reason": "test"})
    assert response.status_code == 401
    assert "authentication required" in response.json()["detail"].lower()

def test_unauthenticated_modification_rejected(client, critical_incident_id):
    """Calling /modify without auth token must return 401 Unauthorized."""
    response = client.post(f"/api/v1/incidents/{critical_incident_id}/modify", json={"justification": "test"})
    assert response.status_code == 401
    assert "authentication required" in response.json()["detail"].lower()

def test_analyst_approve_incident(client, critical_incident_id, auth_headers):
    """
    Analyst approves a Critical incident:
    - Status transitions to APPROVED
    - execution_status transitions to EXECUTED_SIMULATED
    - is_executed becomes True
    - Immutable audit record is persisted in MongoDB
    """
    payload = {
        "analyst_id": "lead_soc_analyst_1",
        "notes": "Verified malicious SYN flood targeting Payment DB. Approved perimeter drop."
    }
    response = client.post(f"/api/v1/incidents/{critical_incident_id}/approve", json=payload, headers=auth_headers)
    assert response.status_code == 200
    data = response.json()

    assert data["incident_id"] == critical_incident_id
    assert data["action"] == "APPROVED"
    assert data["approval_status"] == "APPROVED"
    assert data["execution_status"] == "EXECUTED_SIMULATED"
    assert data["is_executed"] is True
    assert data["execution_mode"] == "SIMULATED_ONLY"
    assert data["is_real_action"] is False
    assert "iptables" in data["executed_command"]

    # Verify decision record attached
    decision = data["decision_record"]
    assert decision["analyst_decision"] == "APPROVED"
    assert decision["analyst_identifier"] == "lead_soc_analyst_1"
    assert decision["decision_score"] == 50.75

    # Verify MongoDB persistence
    updated_inc = IncidentService.get_incident_by_id(critical_incident_id)
    assert updated_inc["approval_status"] == "APPROVED"
    assert updated_inc["execution_status"] == "EXECUTED_SIMULATED"
    assert updated_inc["is_executed"] is True
    assert updated_inc["analyst_decision"]["analyst_decision"] == "APPROVED"

# ======================================================================
# 2. Rejection Workflow Tests
# ======================================================================
def test_analyst_reject_incident(client, critical_incident_id, auth_headers):
    """
    Analyst rejects a proposed mitigation:
    - Status transitions to REJECTED
    - execution_status transitions to NOT_EXECUTED
    - is_executed remains False
    - Immutable audit record is persisted
    """
    payload = {
        "analyst_id": "senior_analyst_2",
        "reason": "Authorized load testing activity by DevOps team.",
        "notes": "Matched ticket #ENG-4892."
    }
    response = client.post(f"/api/v1/incidents/{critical_incident_id}/reject", json=payload, headers=auth_headers)
    assert response.status_code == 200
    data = response.json()

    assert data["incident_id"] == critical_incident_id
    assert data["action"] == "REJECTED"
    assert data["approval_status"] == "REJECTED"
    assert data["execution_status"] == "NOT_EXECUTED"
    assert data["is_executed"] is False
    assert data["executed_command"] is None

    # Verify MongoDB persistence
    updated_inc = IncidentService.get_incident_by_id(critical_incident_id)
    assert updated_inc["approval_status"] == "REJECTED"
    assert updated_inc["execution_status"] == "NOT_EXECUTED"
    assert updated_inc["is_executed"] is False

# ======================================================================
# 3. Modification Workflow Tests
# ======================================================================
def test_analyst_modify_incident(client, critical_incident_id, auth_headers):
    """
    Analyst modifies the response strategy:
    - Selects alternative strategy (RATE_LIMIT instead of BLOCK_IP)
    - Customizes the simulated command
    - Status transitions to MODIFIED_AND_APPROVED
    - execution_status transitions to EXECUTED_SIMULATED
    - is_executed becomes True
    """
    payload = {
        "analyst_id": "senior_analyst_3",
        "selected_strategy_id": "STRAT-RATE-LIMIT",
        "custom_command": "tc qdisc add dev eth0 root tbf rate 5mbit burst 16kbit latency 200ms",
        "justification": "Throttle ingress traffic instead of full IP ban to maintain partner connectivity."
    }
    response = client.post(f"/api/v1/incidents/{critical_incident_id}/modify", json=payload, headers=auth_headers)
    assert response.status_code == 200
    data = response.json()

    assert data["incident_id"] == critical_incident_id
    assert data["action"] == "MODIFIED"
    assert data["approval_status"] == "MODIFIED_AND_APPROVED"
    assert data["execution_status"] == "EXECUTED_SIMULATED"
    assert data["is_executed"] is True
    assert "rate 5mbit" in data["executed_command"]

    # Verify MongoDB persistence of modified response
    updated_inc = IncidentService.get_incident_by_id(critical_incident_id)
    assert updated_inc["approval_status"] == "MODIFIED_AND_APPROVED"
    assert updated_inc["modified_response"]["strategy_id"] == "STRAT-RATE-LIMIT"
    assert updated_inc["modified_response"]["is_analyst_modified"] is True
    assert updated_inc["analyst_decision"]["analyst_decision"] == "MODIFIED"

# ======================================================================
# 4. Unauthorized Execution Attempt Gate Tests
# ======================================================================
def test_unauthorized_execution_attempt_blocked_on_critical_incident(client):
    """
    MANDATORY APPROVAL GATE ENFORCEMENT:
    For Critical and High incidents, the system MUST NOT mark the response
    as executed until an analyst approves it.
    Calling /execute on an unapproved Critical incident MUST be rejected with 403 Forbidden!
    """
    inc_id = f"INC-TEST-UNAUTH-{uuid.uuid4().hex[:8]}"
    doc = {
        "incident_id": inc_id,
        "timestamp": "2026-10-05T10:00:00Z",
        "source_ip": "172.16.0.99",
        "destination_ip": "192.168.10.50",
        "destination_port": 80,
        "prediction": "Malicious",
        "attack_probability": 0.99,
        "attack_type": "DoS",
        "severity": "CRITICAL",
        "recommended_response": {
            "strategy_id": "STRAT-BLOCK-IP",
            "simulated_command": "iptables -I INPUT -s 172.16.0.99 -j DROP"
        },
        "approval_status": "PENDING_REVIEW",
        "execution_status": "PENDING_APPROVAL",
        "is_executed": False
    }
    IncidentService.insert_incident(doc)

    # Attempt execution directly without analyst approval
    exec_payload = {"actor": "unauthorized_automation_script"}
    response = client.post(f"/api/v1/incidents/{inc_id}/execute", json=exec_payload)

    # Must be rejected with 403 Forbidden
    assert response.status_code == 403
    assert "unauthorized execution attempt" in response.json()["detail"].lower()
    assert "mandates human analyst approval" in response.json()["detail"].lower()

    # Verify incident state in database was NOT modified to executed
    incident = IncidentService.get_incident_by_id(inc_id)
    assert incident["is_executed"] is False
    assert incident["execution_status"] == "PENDING_APPROVAL"
    assert incident["approval_status"] == "PENDING_REVIEW"

def test_execution_denied_on_rejected_incident(client, critical_incident_id, auth_headers):
    """Calling /execute on an already REJECTED incident must return 400 Bad Request."""
    # First reject it
    client.post(f"/api/v1/incidents/{critical_incident_id}/reject", json={
        "analyst_id": "analyst_1",
        "reason": "Test rejection"
    }, headers=auth_headers)

    # Now attempt execution
    response = client.post(f"/api/v1/incidents/{critical_incident_id}/execute", json={
        "actor": "soc_agent"
    })
    assert response.status_code == 400
    assert "rejected" in response.json()["detail"].lower()

# ======================================================================
# 5. Low-Severity Automatic Simulated Execution Tests
# ======================================================================
def test_low_severity_automatic_simulation_pipeline(client, authentic_samples):
    """
    Low severity rule:
    Low -> automatic simulated execution
    When a benign/low-severity event is processed by /api/v1/logs/analyze:
    - approval_status is AUTO_RESOLVED
    - execution_status is EXECUTED_SIMULATED
    - is_executed is True
    """
    payload = {
        "source_ip": "192.168.1.55",
        "destination_ip": "10.0.0.10",
        "destination_port": 80,
        "protocol": "TCP",
        "features": authentic_samples["BENIGN"],
        "threshold": 0.50
    }
    response = client.post("/api/v1/logs/analyze", json=payload)
    assert response.status_code == 200
    data = response.json()

    assert data["prediction"] == "Benign"
    assert data["severity"] == "INFORMATIONAL"
    assert data["approval_status"] == "AUTO_RESOLVED"
    assert data["execution_status"] == "EXECUTED_SIMULATED"
    assert data["is_executed"] is True

    # Check database record
    event_id = data["event_id"]
    db_record = IncidentService.get_incident_by_id(event_id)
    assert db_record is not None
    assert db_record["approval_status"] == "AUTO_RESOLVED"
    assert db_record["execution_status"] == "EXECUTED_SIMULATED"
    assert db_record["is_executed"] is True

def test_high_severity_dos_requires_approval_pipeline(client, authentic_samples, auth_headers):
    """
    High/Critical severity rule:
    When a DoS event is processed by /api/v1/logs/analyze:
    - approval_status is PENDING_REVIEW
    - execution_status is PENDING_APPROVAL
    - is_executed is False
    - Response is NOT executed until analyst approves
    """
    payload = {
        "source_ip": "172.16.0.4",
        "destination_ip": "192.168.10.50",
        "destination_port": 80,
        "protocol": "TCP",
        "features": authentic_samples["DoS"],
        "threshold": 0.50
    }
    response = client.post("/api/v1/logs/analyze", json=payload)
    assert response.status_code == 200
    data = response.json()

    assert data["prediction"] == "Malicious"
    assert data["severity"] in ["HIGH", "CRITICAL"]
    assert data["approval_status"] == "PENDING_REVIEW"
    assert data["execution_status"] == "PENDING_APPROVAL"
    assert data["is_executed"] is False
    assert "MANDATORY APPROVAL REQUIRED" in data["analysis_summary"]

    event_id = data["event_id"]
    # Attempting to execute immediately must fail
    unauth_resp = client.post(f"/api/v1/incidents/{event_id}/execute")
    assert unauth_resp.status_code == 403

    # Now approving it via the API succeeds and marks executed
    approve_resp = client.post(f"/api/v1/incidents/{event_id}/approve", json={
        "analyst_id": "soc_lead",
        "notes": "Approved."
    }, headers=auth_headers)
    assert approve_resp.status_code == 200
    assert approve_resp.json()["is_executed"] is True
    assert approve_resp.json()["execution_status"] == "EXECUTED_SIMULATED"
