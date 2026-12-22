"""
Module 5: Business Impact Analysis (BIA) Test Suite
---------------------------------------------------
Tests:
1. AssetMetadata normalization and bounds clamping (0-100 scale)
2. Configurable formula BI = (A + S + U + D) / 4 under equal and custom weights
3. Dynamic plain-language explanation generation
4. Academic prototype transparency and disclaimer verification
5. Demo seed asset data separation and DEMO_NOTICE verification
6. Unmapped endpoint fallback profile handling
7. End-to-end integration into /api/v1/logs/analyze and MongoDB persistence
8. REST API endpoints for standalone calculation and asset catalog inspection
"""

import json
import uuid
import pytest
from fastapi.testclient import TestClient
from backend.main import app
from services.business_impact import (
    AssetMetadata,
    BusinessImpactAnalyzer,
    get_bia_analyzer,
    normalize_to_hundred
)
from backend.database.connection import db_manager
from backend.database.incident_service import IncidentService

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
# 1. Normalization & Asset Metadata Model Tests
# ----------------------------------------------------------------------
def test_normalize_to_hundred_helper():
    assert normalize_to_hundred(75.0) == 75.0
    # 1-10 scale auto-conversion
    assert normalize_to_hundred(9.0) == 90.0
    assert normalize_to_hundred(10.0) == 100.0
    # Bounds clamping
    assert normalize_to_hundred(150.0) == 100.0
    assert normalize_to_hundred(-20.0) == 0.0
    # Invalid fallback
    assert normalize_to_hundred("not_a_number") == 50.0

def test_asset_metadata_model_validation():
    asset = AssetMetadata(
        asset_id="TEST-ASSET-01",
        asset_name="Test Web Server",
        asset_type="Server",
        asset_criticality=8.5,        # 1-10 scale -> 85.0
        service_importance=90.0,      # 0-100 scale
        active_user_count_score=110,  # Clamped to 100.0
        infrastructure_dependency=3.0 # 1-10 scale -> 30.0
    )
    assert asset.asset_criticality == 85.0
    assert asset.service_importance == 90.0
    assert asset.active_user_count_score == 100.0
    assert asset.infrastructure_dependency == 30.0

# ----------------------------------------------------------------------
# 2. BIA Formula & Configurable Weights Tests
# ----------------------------------------------------------------------
def test_default_equal_weighting_formula():
    analyzer = BusinessImpactAnalyzer()
    asset = AssetMetadata(
        asset_id="TEST-ASSET-CALC",
        asset_name="Standard Application Server",
        asset_criticality=80.0,
        service_importance=60.0,
        active_user_count_score=40.0,
        infrastructure_dependency=20.0
    )
    # Expected: (80 + 60 + 40 + 20) / 4 = 200 / 4 = 50.0
    result = analyzer.calculate_impact(asset)
    assert result.business_impact_score == 50.0
    assert result.impact_level == "MEDIUM"
    assert result.component_scores["asset_criticality"] == 80.0
    assert result.component_scores["service_importance"] == 60.0
    assert result.component_scores["active_user_count_score"] == 40.0
    assert result.component_scores["infrastructure_dependency"] == 20.0

def test_custom_configurable_weights():
    # Weight A twice as much, D ignored
    custom_weights = {"A": 2.0, "S": 1.0, "U": 1.0, "D": 0.0}
    analyzer = BusinessImpactAnalyzer(weights=custom_weights)
    asset = AssetMetadata(
        asset_id="TEST-ASSET-WEIGHTS",
        asset_name="Weighted Test Node",
        asset_criticality=100.0,
        service_importance=50.0,
        active_user_count_score=50.0,
        infrastructure_dependency=0.0
    )
    # Expected: (2*100 + 1*50 + 1*50 + 0*0) / (2 + 1 + 1 + 0) = 300 / 4 = 75.0
    result = analyzer.calculate_impact(asset)
    assert result.business_impact_score == 75.0
    assert result.impact_level == "HIGH"

# ----------------------------------------------------------------------
# 3. Dynamic Explanation Generation Tests
# ----------------------------------------------------------------------
def test_dynamic_explanation_high_impact():
    analyzer = get_bia_analyzer()
    asset = AssetMetadata(
        asset_id="TEST-HIGH-IMPACT",
        asset_name="Core Database Node",
        asset_criticality=50.0,
        service_importance=95.0,
        active_user_count_score=40.0,
        infrastructure_dependency=90.0
    )
    # Score: (50 + 95 + 40 + 90) / 4 = 275 / 4 = 68.75 -> HIGH
    result = analyzer.calculate_impact(asset)
    assert result.impact_level == "HIGH"
    assert "service importance" in result.explanation
    assert "infrastructure dependency" in result.explanation

def test_dynamic_explanation_low_impact():
    analyzer = get_bia_analyzer()
    asset = AssetMetadata(
        asset_id="TEST-LOW-IMPACT",
        asset_name="Developer Sandbox",
        asset_criticality=20.0,
        service_importance=15.0,
        active_user_count_score=10.0,
        infrastructure_dependency=15.0
    )
    # Score: (20 + 15 + 10 + 15) / 4 = 60 / 4 = 15.0 -> LOW
    result = analyzer.calculate_impact(asset)
    assert result.impact_level == "LOW"
    assert "low" in result.explanation.lower()

# ----------------------------------------------------------------------
# 4. Academic Prototype Notice & Demo Data Separation
# ----------------------------------------------------------------------
def test_academic_prototype_disclaimer():
    analyzer = get_bia_analyzer()
    asset = analyzer.get_fallback_asset()
    result = analyzer.calculate_impact(asset)
    assert result.is_academic_prototype is True
    assert "ACADEMIC PROTOTYPE NOTICE" in result.disclaimer
    assert "not an actuarial" in result.disclaimer.lower()

def test_demo_assets_catalog_loading():
    # Verify file has explicit demonstration warning
    with open("data/demo_assets.json", "r", encoding="utf-8") as f:
        raw_data = json.load(f)
    assert "DEMO_NOTICE" in raw_data
    assert "ACADEMIC DEMONSTRATION DATA ONLY" in raw_data["DEMO_NOTICE"]

    analyzer = BusinessImpactAnalyzer()
    demo_assets = analyzer.get_all_demo_assets()
    assert len(demo_assets) >= 5

    # Check lookup by ID
    payment_db = analyzer.get_asset_by_id("ASSET-PROD-DB-01")
    assert payment_db is not None
    assert payment_db.asset_type == "Database"
    assert payment_db.asset_criticality == 95.0

    # Check lookup by IP
    db_by_ip = analyzer.get_asset_by_ip("192.168.10.50")
    assert db_by_ip is not None
    assert db_by_ip.asset_id == "ASSET-PROD-DB-01"

# ----------------------------------------------------------------------
# 5. Pipeline Integration & MongoDB Persistence
# ----------------------------------------------------------------------
def test_pipeline_e2e_bia_enrichment(client, authentic_samples):
    unique_event_id = f"bia-test-{uuid.uuid4().hex[:8]}"
    # Target the payment database IP from demo_assets: 192.168.10.50
    payload = {
        "event_id": unique_event_id,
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

    # Verify BIA response section
    assert data["business_impact"] is not None
    bia = data["business_impact"]
    assert bia["affected_asset_id"] == "ASSET-PROD-DB-01"
    assert bia["impact_level"] == "CRITICAL"
    assert bia["business_impact_score"] >= 80.0
    assert "business impact" in data["analysis_summary"].lower()

    # Verify MongoDB record persistence
    if db_manager.is_connected():
        persisted = IncidentService.get_incident_by_id(unique_event_id)
        assert persisted is not None
        assert persisted["business_impact"] is not None
        assert persisted["business_impact"]["affected_asset_id"] == "ASSET-PROD-DB-01"
        assert persisted["business_impact"]["impact_level"] == "CRITICAL"

def test_pipeline_unmapped_ip_uses_fallback(client, authentic_samples):
    unique_event_id = f"unmapped-test-{uuid.uuid4().hex[:8]}"
    payload = {
        "event_id": unique_event_id,
        "source_ip": "10.0.0.1",
        "destination_ip": "198.51.100.99",  # Unmapped IP
        "destination_port": 80,
        "features": authentic_samples["BENIGN"]
    }
    response = client.post("/api/v1/logs/analyze", json=payload)
    assert response.status_code == 200
    data = response.json()
    assert data["business_impact"] is not None
    assert data["business_impact"]["affected_asset_id"] == "ASSET-GENERIC-UNMAPPED"
    assert data["business_impact"]["business_impact_score"] == 50.0

# ----------------------------------------------------------------------
# 6. REST API Endpoints
# ----------------------------------------------------------------------
def test_bia_calculate_api_endpoint(client):
    payload = {
        "asset": {
            "asset_id": "API-TEST-NODE",
            "asset_name": "API Test Node",
            "asset_criticality": 100.0,
            "service_importance": 100.0,
            "active_user_count_score": 100.0,
            "infrastructure_dependency": 100.0
        }
    }
    response = client.post("/api/v1/bia/calculate", json=payload)
    assert response.status_code == 200
    data = response.json()
    assert data["business_impact_score"] == 100.0
    assert data["impact_level"] == "CRITICAL"
    assert data["is_academic_prototype"] is True

def test_bia_assets_api_endpoints(client):
    # List assets
    list_resp = client.get("/api/v1/bia/assets")
    assert list_resp.status_code == 200
    assets = list_resp.json()
    assert len(assets) >= 5

    # Get single asset by ID
    get_resp = client.get("/api/v1/bia/assets/ASSET-PROD-DB-01")
    assert get_resp.status_code == 200
    assert get_resp.json()["asset_id"] == "ASSET-PROD-DB-01"

    # Get single asset by IP
    get_ip_resp = client.get("/api/v1/bia/assets/192.168.10.50")
    assert get_ip_resp.status_code == 200
    assert get_ip_resp.json()["asset_id"] == "ASSET-PROD-DB-01"

    # Get non-existent asset
    not_found_resp = client.get("/api/v1/bia/assets/NONEXISTENT-ASSET-999")
    assert not_found_resp.status_code == 404
