"""
API Endpoint Test Suite
-----------------------
Verifies FastAPI endpoints using TestClient:
- GET  /api/v1/health
- POST /api/v1/threat/predict (valid, empty, invalid types, strict mode)
- POST /api/v1/logs/analyze (valid benign, valid DoS, invalid port, missing fields)
- GET  /
"""

import json
import pytest
from fastapi.testclient import TestClient
from backend.main import app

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
# 1. Health & Root Endpoint Tests
# ----------------------------------------------------------------------
def test_health_endpoint(client):
    response = client.get("/api/v1/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "healthy"
    assert data["model_version"] == "xgboost_v1.0"
    assert data["model_type"] == "XGBClassifier"
    assert data["supported_features_count"] == 36
    assert "BENIGN" in data["supported_classes"]
    assert "DoS" in data["supported_classes"]

def test_root_endpoint(client):
    response = client.get("/")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "operational"
    assert "/docs" in data["docs"]

# ----------------------------------------------------------------------
# 2. Threat Prediction Endpoint Tests (/api/v1/threat/predict)
# ----------------------------------------------------------------------
def test_threat_predict_valid(client, authentic_samples):
    payload = {
        "features": authentic_samples["DoS"],
        "threshold": 0.50,
        "strict": False
    }
    response = client.post("/api/v1/threat/predict", json=payload)
    assert response.status_code == 200
    data = response.json()
    assert data["prediction"] == "Malicious"
    assert data["attack_category"] == "DoS"
    assert data["attack_probability"] >= 0.50
    assert data["model_version"] == "xgboost_v1.0"
    assert len(data["class_probabilities"]) == 5

def test_threat_predict_empty_features(client):
    payload = {"features": {}}
    response = client.post("/api/v1/threat/predict", json=payload)
    assert response.status_code == 400
    assert "empty" in response.json()["detail"].lower()

def test_threat_predict_invalid_type(client):
    payload = {
        "features": {
            "Destination Port": "not_a_valid_port"
        }
    }
    response = client.post("/api/v1/threat/predict", json=payload)
    assert response.status_code == 422
    assert "invalid" in response.json()["detail"].lower()

def test_threat_predict_strict_missing_features(client):
    payload = {
        "features": {
            "Destination Port": 80
        },
        "strict": True
    }
    response = client.post("/api/v1/threat/predict", json=payload)
    assert response.status_code == 422
    assert "missing" in response.json()["detail"].lower()

# ----------------------------------------------------------------------
# 3. Log Telemetry Analysis Endpoint Tests (/api/v1/logs/analyze)
# ----------------------------------------------------------------------
def test_logs_analyze_benign_event(client, authentic_samples):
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
    assert data["attack_category"] == "BENIGN"
    assert data["attack_probability"] < 0.50
    assert data["destination_port"] == 80
    assert "BENIGN" in data["analysis_summary"]
    assert "event_id" in data
    assert len(data["event_id"]) > 0

def test_logs_analyze_dos_event(client, authentic_samples):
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
    assert data["attack_category"] == "DoS"
    assert data["attack_probability"] >= 0.50
    assert "ALERT" in data["analysis_summary"]
    assert len(data["top_contributing_features"]) > 0
    assert "event_id" in data

def test_logs_analyze_invalid_port(client):
    payload = {
        "source_ip": "10.0.0.1",
        "destination_ip": "10.0.0.2",
        "destination_port": 99999,  # Port out of range (> 65535)
        "features": {"Flow Duration": 100}
    }
    response = client.post("/api/v1/logs/analyze", json=payload)
    assert response.status_code == 422

def test_logs_analyze_missing_features_dict(client):
    payload = {
        "source_ip": "10.0.0.1",
        "destination_ip": "10.0.0.2",
        "destination_port": 80,
        "features": {}  # Empty features dict
    }
    response = client.post("/api/v1/logs/analyze", json=payload)
    assert response.status_code == 400
    assert "empty" in response.json()["detail"].lower()
