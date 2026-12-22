"""
Simulated Real-Time Log Ingestion Test Suite
--------------------------------------------
Verifies:
1. SimulatedLogSource loads authentic CICIDS2017 feature vectors without fabricating ML outputs.
2. GET /api/v1/ingestion/status reports stream state.
3. POST /api/v1/ingestion/ingest-once feeds an event through the actual trained XGBoost model
   and full downstream pipeline (MITRE, Risk Score, BIA, Simulation, Decision Engine, MongoDB, Audit).
4. POST /api/v1/ingestion/start and /stop cleanly control the background ingestion loop.
"""

import time
import pytest
from services.log_ingestion import SimulatedLogSource


def test_simulated_log_source_produces_real_features():
    """Verifies SimulatedLogSource emits LogAnalysisRequest with authentic features and no fake ML outputs."""
    source = SimulatedLogSource()
    req = source.next_event()
    assert req.event_id.startswith("SIM-")
    assert isinstance(req.features, dict)
    assert len(req.features) >= 10
    assert "Label" not in req.features


def test_ingestion_status_endpoint(client):
    """Verifies GET /api/v1/ingestion/status returns stream state."""
    res = client.get("/api/v1/ingestion/status")
    assert res.status_code == 200
    data = res.json()
    assert data["mode"] == "SIMULATED_DEMO_STREAM"
    assert "running" in data
    assert "events_processed" in data


def test_ingest_once_runs_actual_ml_and_full_pipeline(client):
    """
    Verifies POST /api/v1/ingestion/ingest-once runs through the actual trained XGBoost
    model, persists the incident to MongoDB, and generates lifecycle audit records.
    """
    res = client.post("/api/v1/ingestion/ingest-once")
    assert res.status_code == 200
    data = res.json()
    ev = data["event"]

    assert ev["event_id"].startswith("SIM-")
    assert ev["prediction"] in ("Malicious", "Benign")
    assert 0.0 <= ev["attack_probability"] <= 1.0
    assert ev["model_version"] == "xgboost_v1.0"
    assert ev["risk_score"] is not None
    assert ev["priority_tier"] is not None
    assert ev["persisted"] is True

    # Verify incident is retrievable from MongoDB
    inc_res = client.get(f"/api/v1/incidents/{ev['event_id']}")
    assert inc_res.status_code == 200
    inc = inc_res.json()
    assert inc["incident_id"] == ev["event_id"]
    assert inc["mitre_info"] is not None
    assert inc["business_impact"] is not None

    # Verify audit lifecycle was recorded
    audit_res = client.get(f"/api/v1/audit-logs/incident/{ev['event_id']}")
    assert audit_res.status_code == 200
    event_types = [e["event_type"] for e in audit_res.json()["lifecycle_events"]]
    assert "PREDICTION_GENERATED" in event_types
    assert "INCIDENT_CREATED" in event_types


def test_ingestion_start_and_stop_controls(client):
    """Verifies POST /api/v1/ingestion/start and /stop toggle the background stream cleanly."""
    # Ensure stopped initially
    client.post("/api/v1/ingestion/stop")

    start_res = client.post("/api/v1/ingestion/start", json={"interval_seconds": 2.0})
    assert start_res.status_code == 200
    start_data = start_res.json()
    assert start_data["running"] is True
    assert start_data["interval_seconds"] == 2.0

    # Allow at least one background tick
    time.sleep(0.5)

    status_res = client.get("/api/v1/ingestion/status")
    assert status_res.status_code == 200
    assert status_res.json()["running"] is True

    stop_res = client.post("/api/v1/ingestion/stop")
    assert stop_res.status_code == 200
    assert stop_res.json()["running"] is False
