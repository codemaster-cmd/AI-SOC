"""
Unit and Integration Tests for Intelligent Risk Score Module
------------------------------------------------------------
Verifies:
1. Formula: Risk = (T + A + B + E) / 4
2. Input normalization to strict 0.0 - 100.0 scale:
   - T (Technical Severity): qualitative strings ("CRITICAL", "HIGH", etc.) and CVSS
   - A (Asset Criticality): 0-100 or 1-10
   - B (Business Value): 0-100 or 1-10
   - E (Exploit Probability): 0.0-1.0 probability or percentage
3. Priority tier classification:
   - P1 Critical (>= 80.0)
   - P2 High (>= 60.0, < 80.0)
   - P3 Medium (>= 40.0, < 60.0)
   - P4 Low (< 40.0)
4. Configurable weights and thresholds
5. Clear separation of concerns:
   - Risk Score: "How serious is this incident?"
   - Decision Score: "Which response provides the best balance between security and business disruption?"
6. REST API Endpoints:
   - POST /api/v1/risk/calculate
   - GET /api/v1/risk/config
   - GET /api/v1/risk/incident/{incident_id}
   - Integration with POST /api/v1/logs/analyze
"""

import json
import pytest
from fastapi.testclient import TestClient
from backend.main import app
from services.risk_scoring import (
    IntelligentRiskEngine,
    RiskAssessmentResult,
    get_risk_engine,
    DEFAULT_TIER_THRESHOLDS
)

@pytest.fixture
def client():
    return TestClient(app)

@pytest.fixture
def risk_engine():
    return IntelligentRiskEngine()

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

# ======================================================================
# 1. Normalization Tests
# ======================================================================
def test_technical_severity_normalization(risk_engine):
    """Verifies strings and CVSS floats normalize to 0-100."""
    assert risk_engine.normalize_technical_severity("CRITICAL") == 100.0
    assert risk_engine.normalize_technical_severity("HIGH") == 80.0
    assert risk_engine.normalize_technical_severity("MEDIUM") == 50.0
    assert risk_engine.normalize_technical_severity("LOW") == 25.0
    assert risk_engine.normalize_technical_severity("INFORMATIONAL") == 10.0
    assert risk_engine.normalize_technical_severity("BENIGN") == 0.0

    # CVSS score (e.g. 7.5 -> 75.0)
    assert risk_engine.normalize_technical_severity(7.5) == 75.0
    assert risk_engine.normalize_technical_severity(9.8) == 98.0
    assert risk_engine.normalize_technical_severity(85.0) == 85.0

def test_asset_and_business_value_normalization(risk_engine):
    """Verifies 1-10 and 0-100 scale handling."""
    # 1-10 scale rating
    assert risk_engine.normalize_asset_criticality(9.0) == 90.0
    assert risk_engine.normalize_business_value(8.5) == 85.0

    # Direct 0-100
    assert risk_engine.normalize_asset_criticality(95.0) == 95.0
    assert risk_engine.normalize_business_value(70.0) == 70.0

def test_exploit_probability_normalization(risk_engine):
    """Verifies probability fraction (0-1) and percentage (0-100)."""
    assert risk_engine.normalize_exploit_probability(0.95) == 95.0
    assert risk_engine.normalize_exploit_probability(0.9991) == 99.91
    assert risk_engine.normalize_exploit_probability(0.05) == 5.0
    assert risk_engine.normalize_exploit_probability(88.0) == 88.0

# ======================================================================
# 2. Formula Calculation & Verification
# ======================================================================
def test_risk_score_calculation_p1_critical(risk_engine):
    """
    Manually verifiable P1 Critical example:
    T = 80.0 ("HIGH")
    A = 95.0 (Payment DB)
    B = 95.0 (Service Importance)
    E = 95.0 (Attack Probability 0.95 -> 95%)
    Risk = (80 + 95 + 95 + 95) / 4 = 365 / 4 = 91.25 -> P1 Critical
    """
    result = risk_engine.calculate_risk(
        technical_severity="HIGH",
        asset_criticality=95.0,
        business_value=95.0,
        exploit_probability=0.95,
        incident_id="INC-P1-TEST",
        asset_name="Payment Database"
    )
    assert isinstance(result, RiskAssessmentResult)
    assert result.risk_score == 91.25
    assert result.priority_tier == "P1 Critical"
    assert result.priority_code == "P1"
    assert "P1 Critical" in result.explanation
    assert "15 minutes" in result.sla_recommendation

def test_risk_score_calculation_p2_high(risk_engine):
    """
    Manually verifiable P2 High example:
    T = 50.0 ("MEDIUM")
    A = 80.0
    B = 70.0
    E = 60.0 (0.60)
    Risk = (50 + 80 + 70 + 60) / 4 = 260 / 4 = 65.0 -> P2 High
    """
    result = risk_engine.calculate_risk(
        technical_severity="MEDIUM",
        asset_criticality=80.0,
        business_value=70.0,
        exploit_probability=0.60,
        incident_id="INC-P2-TEST"
    )
    assert result.risk_score == 65.0
    assert result.priority_tier == "P2 High"
    assert result.priority_code == "P2"
    assert "1 hour" in result.sla_recommendation

def test_risk_score_calculation_p3_medium(risk_engine):
    """
    Manually verifiable P3 Medium example:
    T = 50.0
    A = 50.0
    B = 50.0
    E = 40.0 (0.40)
    Risk = (50 + 50 + 50 + 40) / 4 = 190 / 4 = 47.5 -> P3 Medium
    """
    result = risk_engine.calculate_risk(
        technical_severity=50.0,
        asset_criticality=50.0,
        business_value=50.0,
        exploit_probability=0.40,
        incident_id="INC-P3-TEST"
    )
    assert result.risk_score == 47.5
    assert result.priority_tier == "P3 Medium"
    assert result.priority_code == "P3"

def test_risk_score_calculation_p4_low(risk_engine):
    """
    Manually verifiable P4 Low example:
    T = 25.0 ("LOW")
    A = 20.0
    B = 15.0
    E = 10.0 (0.10)
    Risk = (25 + 20 + 15 + 10) / 4 = 70 / 4 = 17.5 -> P4 Low
    """
    result = risk_engine.calculate_risk(
        technical_severity="LOW",
        asset_criticality=20.0,
        business_value=15.0,
        exploit_probability=0.10,
        incident_id="INC-P4-TEST"
    )
    assert result.risk_score == 17.5
    assert result.priority_tier == "P4 Low"
    assert result.priority_code == "P4"

# ======================================================================
# 3. Custom Weights and Thresholds Tests
# ======================================================================
def test_risk_score_custom_weights(risk_engine):
    """Custom weights: prioritize Asset Criticality (w_A=2.0)."""
    # T=50, A=100, B=50, E=50
    # Weights: w_T=1, w_A=2, w_B=1, w_E=1 -> sum=5
    # Weighted = (1*50 + 2*100 + 1*50 + 1*50) / 5 = (50 + 200 + 50 + 50) / 5 = 350 / 5 = 70.0
    result = risk_engine.calculate_risk(
        technical_severity=50.0,
        asset_criticality=100.0,
        business_value=50.0,
        exploit_probability=0.50,
        custom_weights={"w_T": 1.0, "w_A": 2.0, "w_B": 1.0, "w_E": 1.0}
    )
    assert result.risk_score == 70.0

def test_risk_score_custom_tier_thresholds(risk_engine):
    """Custom thresholds: stricter P1 threshold at 90.0."""
    # Score = 85.0
    # Default: P1 Critical (>= 80.0)
    # Stricter: P2 High (< 90.0)
    custom_thresh = {"P1": 90.0, "P2": 70.0, "P3": 50.0}
    tier, code = risk_engine.classify_priority_tier(85.0, custom_thresh)
    assert tier == "P2 High"
    assert code == "P2"

# ======================================================================
# 4. Separation of Concerns: Risk Score vs Decision Score
# ======================================================================
def test_separation_of_concerns_documentation(risk_engine):
    """Verifies clear conceptual distinction between Risk Score and Decision Score."""
    result = risk_engine.calculate_risk(
        technical_severity="CRITICAL",
        asset_criticality=90.0,
        business_value=90.0,
        exploit_probability=0.99
    )
    assert result.module_role == "INCIDENT_TRIAGE_SERIOUSNESS"
    assert "ACADEMIC PROTOTYPE NOTICE" in result.disclaimer
    assert "distinct from the Response Decision Score" in result.disclaimer

# ======================================================================
# 5. REST API Endpoints Tests
# ======================================================================
def test_api_risk_config_endpoint(client):
    """GET /api/v1/risk/config returns expected formulas and tiers."""
    response = client.get("/api/v1/risk/config")
    assert response.status_code == 200
    data = response.json()
    assert "Risk = (T + A + B + E) / 4" in data["formula"]
    assert "P1 Critical" in data["priority_tiers"]
    assert data["tier_thresholds"]["P1"] == 80.0
    assert "risk_score_role" in data["separation_of_concerns"]
    assert "decision_score_role" in data["separation_of_concerns"]

def test_api_risk_calculate_endpoint(client):
    """POST /api/v1/risk/calculate calculates score and tier."""
    payload = {
        "incident_id": "INC-API-TEST-01",
        "technical_severity": "HIGH",
        "asset_criticality": 95.0,
        "business_value": 90.0,
        "exploit_probability": 0.95,
        "asset_name": "Payment Database"
    }
    response = client.post("/api/v1/risk/calculate", json=payload)
    assert response.status_code == 200
    data = response.json()
    assert data["incident_id"] == "INC-API-TEST-01"
    assert data["priority_code"] == "P1"
    assert data["priority_tier"] == "P1 Critical"
    assert data["risk_score"] == 90.0
    assert data["components"]["T_technical_severity"] == 80.0
    assert data["components"]["A_asset_criticality"] == 95.0

def test_api_risk_in_logs_analyze_pipeline(client, authentic_samples):
    """
    End-to-End Test:
    Verify POST /api/v1/logs/analyze evaluates Intelligent Risk Score
    and returns risk_score, priority_tier, and risk_assessment.
    """
    payload = {
        "source_ip": "172.16.0.4",
        "destination_ip": "192.168.10.50",  # Payment Database
        "destination_port": 80,
        "protocol": "TCP",
        "features": authentic_samples["DoS"],
        "threshold": 0.50
    }
    response = client.post("/api/v1/logs/analyze", json=payload)
    assert response.status_code == 200
    data = response.json()

    assert data["prediction"] == "Malicious"
    assert data["risk_score"] is not None
    assert data["priority_tier"] is not None
    assert data["risk_assessment"] is not None
    assert data["risk_score"] >= 80.0
    assert data["priority_tier"] == "P1 Critical"
    assert "Risk:" in data["analysis_summary"]

    # Verify querying persisted incident risk endpoint
    event_id = data["event_id"]
    risk_resp = client.get(f"/api/v1/risk/incident/{event_id}")
    assert risk_resp.status_code == 200
    risk_data = risk_resp.json()
    assert risk_data["priority_code"] == "P1"
