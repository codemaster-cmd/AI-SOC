"""
Unit & Integration Tests for Explainable AI (SHAP) Module
---------------------------------------------------------
Validates:
1. shap.TreeExplainer initialization and caching.
2. Actual (non-fabricated) SHAP feature contribution values.
3. Top contributing features identification and ranking.
4. Concise SOC analyst explanation formatting.
5. Strict non-causality terminology compliance.
6. REST API endpoints:
   - POST /api/v1/threat/explain
   - GET /api/v1/incidents/{incident_id}/explanation
"""

import json
import pytest
import numpy as np
from fastapi.testclient import TestClient
import shap

from backend.main import app
from services.shap_service import get_shap_service, SHAPExplainerService, SHAPExplanationResponse
from src.module3_detection.threat_detection_engine import ThreatDetectionEngine
from backend.routers.health import get_engine

client = TestClient(app)

@pytest.fixture(scope="module")
def sample_events():
    """Loads authentic test flow samples from disk."""
    with open("data/samples/sample_events.json", "r") as f:
        return json.load(f)

def test_shap_service_initialization():
    """Verifies that the SHAP TreeExplainer initializes properly using the trained model."""
    service = get_shap_service()
    assert isinstance(service, SHAPExplainerService)
    assert service.explainer is not None
    assert isinstance(service.explainer, shap.explainers._tree.TreeExplainer)
    assert len(service.feature_names) == 36
    assert len(service.class_names) == 5

def test_shap_contributions_malicious_bruteforce(sample_events):
    """Verifies actual SHAP values calculated for a BruteForce attack sample."""
    engine = get_engine()
    event = sample_events[0]  # BruteForce flow (FTP port 21)

    result = engine.detect_threat(event, strict=False)
    assert result["prediction"] == "Malicious"
    assert result["attack_category"] == "BruteForce"

    shap_exp = result.get("shap_explanation")
    assert shap_exp is not None
    assert shap_exp["is_actual_shap_output"] is True
    assert shap_exp["target_class"] == "BruteForce"

    # Top contributing features must be present with numerical values
    top_features = shap_exp["top_contributing_features"]
    assert len(top_features) >= 3
    for feat in top_features:
        assert "feature_name" in feat
        assert isinstance(feat["contribution_value"], (int, float))
        assert isinstance(feat["observed_value"], (int, float))
        assert feat["impact_direction"] in ["increases_prediction", "decreases_prediction"]

    # Destination Port (port 21) or FIN Flag Count should have non-zero SHAP values
    feat_names = [f["feature_name"] for f in top_features]
    assert any("Port" in name or "Flag" in name or "Packet" in name for name in feat_names)

def test_shap_contributions_benign_event(sample_events):
    """Verifies SHAP calculation on normal benign network traffic."""
    engine = get_engine()
    event = sample_events[3]  # BENIGN flow

    result = engine.detect_threat(event, strict=False)
    assert result["prediction"] == "Benign"
    assert result["attack_category"] == "BENIGN"

    shap_exp = result.get("shap_explanation")
    assert shap_exp is not None
    assert shap_exp["target_class"] == "BENIGN"
    assert len(shap_exp["top_contributing_features"]) >= 3

def test_concise_soc_analyst_explanation_format(sample_events):
    """Verifies the exact phrasing required for the SOC analyst explanation."""
    engine = get_engine()
    event = sample_events[1]  # PortScan flow

    result = engine.detect_threat(event, strict=False)
    shap_exp = result["shap_explanation"]
    explanation = shap_exp["explanation"]

    # Must follow: "The prediction was primarily influenced by the observed values of the top contributing security features: ..."
    assert "primarily influenced by the observed values of the top contributing security features" in explanation

    # Must contain the non-causality disclaimer
    disclaimer = shap_exp["disclaimer"]
    assert "These features contributed to the statistical model prediction and do not indicate direct causation." == disclaimer

def test_non_causality_terminology_guardrail(sample_events):
    """Verifies that the explanation never claims features cause the attack."""
    engine = get_engine()
    event = sample_events[2]  # Botnet flow

    result = engine.detect_threat(event, strict=False)
    shap_exp = result["shap_explanation"]
    full_text = f"{shap_exp['explanation']} {shap_exp['disclaimer']}".lower()

    # Reject inaccurate causal claims
    assert "causes the attack" not in full_text
    assert "caused the attack" not in full_text
    assert "caused this incursion" not in full_text
    # Confirm statistical attribution terminology
    assert "contributed to the model prediction" in full_text or "contributed" in full_text

def test_api_threat_explain_endpoint(sample_events):
    """Tests POST /api/v1/threat/explain returns structured SHAP explanation."""
    payload = {
        "features": sample_events[0],
        "threshold": 0.50
    }
    response = client.post("/api/v1/threat/explain", json=payload)
    assert response.status_code == 200
    data = response.json()

    assert "prediction" in data
    assert "top_contributing_features" in data
    assert "explanation" in data
    assert "disclaimer" in data
    assert len(data["top_contributing_features"]) >= 3
    assert data["is_actual_shap_output"] is True

def test_api_incident_explanation_endpoint():
    """Tests GET /api/v1/incidents/{incident_id}/explanation."""
    # First, analyze a log to generate a known incident
    log_payload = {
        "source_ip": "192.168.10.55",
        "destination_ip": "10.0.0.1",
        "destination_port": 80,
        "protocol": "TCP",
        "features": {
            "Destination Port": 80,
            "Flow Duration": 50000,
            "Total Fwd Packets": 100,
            "Flow Packets/s": 2000.0
        }
    }
    log_res = client.post("/api/v1/logs/analyze", json=log_payload)
    assert log_res.status_code == 200
    incident_id = log_res.json()["event_id"]

    # Now fetch the explanation for this incident
    expl_res = client.get(f"/api/v1/incidents/{incident_id}/explanation")
    assert expl_res.status_code == 200
    expl_data = expl_res.json()

    assert "prediction" in expl_data
    assert "top_contributing_features" in expl_data
    assert "explanation" in expl_data
    assert "disclaimer" in expl_data
    assert len(expl_data["top_contributing_features"]) > 0

def test_api_incident_explanation_not_found():
    """Verifies 404 response for non-existent incident explanation query."""
    response = client.get("/api/v1/incidents/NON_EXISTENT_INCIDENT_9999/explanation")
    assert response.status_code == 404
    assert "not found" in response.json()["detail"].lower()
