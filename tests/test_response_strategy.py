"""
Module 6: Response Strategy Generation Test Suite
-------------------------------------------------
Validates:
1. Strategy library configuration schema & prototype disclaimer
2. Context-sensitive strategy filtering by attack type & asset type
3. Guarantee that multiple candidate strategies are generated for each malicious incident
4. Passive non-intrusive MONITOR_ONLY strategy for benign traffic
5. Strict SIMULATED-ONLY safety guarantee (zero real OS/firewall execution)
6. End-to-end integration into /api/v1/logs/analyze and MongoDB persistence
7. REST API endpoints for strategy inspection and candidate generation
"""

import json
import uuid
import pytest
from fastapi.testclient import TestClient
from backend.main import app
from services.response_strategy import (
    ResponseStrategy,
    ResponseStrategyGenerator,
    get_strategy_generator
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
# 1. Strategy Library Configuration & Schema Tests
# ----------------------------------------------------------------------
def test_strategy_library_configuration():
    with open("config/response_strategies.json", "r", encoding="utf-8") as f:
        data = json.load(f)

    assert "STRATEGY_NOTICE" in data
    assert "PROTOTYPE CONFIGURATION VALUES" in data["STRATEGY_NOTICE"]

    strategies = data.get("strategies", [])
    assert len(strategies) >= 5

    required_action_types = {"BLOCK_IP", "RATE_LIMIT", "ISOLATE_HOST", "DISABLE_ACCOUNT", "MONITOR_ONLY"}
    found_action_types = {s["action_type"] for s in strategies}
    assert required_action_types.issubset(found_action_types)

    for s in strategies:
        assert "strategy_id" in s
        assert "name" in s
        assert "description" in s
        assert "applicable_attack_types" in s
        assert "applicable_asset_types" in s
        assert 0.0 <= s["mitigation_strength"] <= 100.0
        assert 0.0 <= s["containment_capability"] <= 100.0
        assert 0.0 <= s["estimated_attack_stopping_probability"] <= 1.0
        assert "simulated_command" in s

def test_response_strategy_pydantic_model():
    strat = ResponseStrategy(
        strategy_id="TEST-BLOCK",
        name="Test Block Action",
        action_type="BLOCK_IP",
        description="Test drop rule",
        applicable_attack_types=["DoS"],
        applicable_asset_types=["Gateway"],
        mitigation_strength=80.0,
        containment_capability=85.0,
        estimated_attack_stopping_probability=0.88,
        simulated_command="iptables -A INPUT -s 1.2.3.4 -j DROP"
    )
    assert strat.execution_mode == "SIMULATED_ONLY"
    assert strat.is_real_action is False
    assert "PROTOTYPE CONFIGURATION VALUE" in strat.disclaimer

# ----------------------------------------------------------------------
# 2. Context-Sensitive Strategy Generation (Multiple Candidates)
# ----------------------------------------------------------------------
def test_generate_candidates_dos_gateway():
    generator = get_strategy_generator()
    incident = {
        "incident_id": "INC-DOS-01",
        "prediction": "Malicious",
        "attack_type": "DoS",
        "source_ip": "172.16.0.4",
        "destination_ip": "10.0.0.50",
        "destination_port": 80
    }
    asset = {
        "asset_id": "ASSET-WEB-DMZ-02",
        "asset_type": "Gateway"
    }

    candidates = generator.generate_candidate_strategies(incident, asset)
    # Must return multiple candidates
    assert len(candidates) >= 2
    action_types = {c.action_type for c in candidates}
    assert "BLOCK_IP" in action_types
    assert "RATE_LIMIT" in action_types
    assert "MONITOR_ONLY" in action_types

    # Verify simulated command interpolation
    block_strat = next(c for c in candidates if c.action_type == "BLOCK_IP")
    assert "172.16.0.4" in block_strat.simulated_command

def test_generate_candidates_bruteforce_domain_controller():
    generator = get_strategy_generator()
    incident = {
        "incident_id": "INC-BRUTE-01",
        "prediction": "Malicious",
        "attack_type": "BruteForce",
        "source_ip": "192.168.1.105",
        "destination_ip": "10.0.0.10",
        "destination_port": 22
    }
    asset = {
        "asset_id": "ASSET-CORP-AD-01",
        "asset_type": "DomainController"
    }

    candidates = generator.generate_candidate_strategies(incident, asset)
    assert len(candidates) >= 2
    action_types = {c.action_type for c in candidates}
    assert "DISABLE_ACCOUNT" in action_types
    assert "BLOCK_IP" in action_types

def test_generate_candidates_botnet_host():
    generator = get_strategy_generator()
    incident = {
        "incident_id": "INC-BOT-01",
        "prediction": "Malicious",
        "attack_type": "Botnet",
        "source_ip": "192.168.1.200",
        "destination_ip": "192.168.10.50",
        "destination_port": 8080
    }
    asset = {
        "asset_id": "ASSET-PROD-DB-01",
        "asset_type": "Database"
    }

    candidates = generator.generate_candidate_strategies(incident, asset)
    assert len(candidates) >= 2
    action_types = {c.action_type for c in candidates}
    assert "ISOLATE_HOST" in action_types
    assert "BLOCK_IP" in action_types

# ----------------------------------------------------------------------
# 3. Benign & Passive Traffic Handling
# ----------------------------------------------------------------------
def test_benign_traffic_returns_monitor_only():
    generator = get_strategy_generator()
    incident = {
        "incident_id": "INC-BENIGN-01",
        "prediction": "Benign",
        "attack_type": "BENIGN"
    }
    candidates = generator.generate_candidate_strategies(incident)
    assert len(candidates) == 1
    assert candidates[0].action_type == "MONITOR_ONLY"
    assert candidates[0].strategy_id == "STRAT-MONITOR-ONLY"

# ----------------------------------------------------------------------
# 4. Strict SIMULATED-ONLY Safety Guarantee
# ----------------------------------------------------------------------
def test_simulated_only_safety_guarantee():
    generator = get_strategy_generator()
    all_strategies = generator.get_all_strategies()
    for strat in all_strategies:
        assert strat.execution_mode == "SIMULATED_ONLY"
        assert strat.is_real_action is False
        assert "PROTOTYPE" in strat.disclaimer

# ----------------------------------------------------------------------
# 5. Pipeline Integration & MongoDB Persistence
# ----------------------------------------------------------------------
def test_pipeline_e2e_response_strategy_enrichment(client, authentic_samples):
    unique_event_id = f"strat-test-{uuid.uuid4().hex[:8]}"
    payload = {
        "event_id": unique_event_id,
        "source_ip": "172.16.0.4",
        "destination_ip": "10.0.0.50",
        "destination_port": 80,
        "protocol": "TCP",
        "features": authentic_samples["DoS"],
        "threshold": 0.50
    }

    response = client.post("/api/v1/logs/analyze", json=payload)
    assert response.status_code == 200
    data = response.json()

    # Verify candidate responses exist in response
    assert data["candidate_responses"] is not None
    assert len(data["candidate_responses"]) >= 2
    for strat in data["candidate_responses"]:
        assert strat["execution_mode"] == "SIMULATED_ONLY"
        assert strat["is_real_action"] is False

    # Verify persistence in MongoDB
    if db_manager.is_connected():
        persisted = IncidentService.get_incident_by_id(unique_event_id)
        assert persisted is not None
        assert persisted["candidate_responses"] is not None
        assert len(persisted["candidate_responses"]) >= 2

# ----------------------------------------------------------------------
# 6. REST API Endpoints
# ----------------------------------------------------------------------
def test_strategies_catalog_api_endpoints(client):
    # List catalog
    resp = client.get("/api/v1/strategies")
    assert resp.status_code == 200
    strats = resp.json()
    assert len(strats) >= 5

    # Get single strategy by ID
    get_resp = client.get("/api/v1/strategies/STRAT-BLOCK-IP")
    assert get_resp.status_code == 200
    assert get_resp.json()["strategy_id"] == "STRAT-BLOCK-IP"

    # Non-existent strategy lookup
    nf_resp = client.get("/api/v1/strategies/STRAT-IMAGINARY-999")
    assert nf_resp.status_code == 404

def test_strategies_generate_api_endpoint(client):
    payload = {
        "incident_id": "API-TEST-INC",
        "attack_type": "DoS",
        "prediction": "Malicious",
        "destination_ip": "10.0.0.50",
        "source_ip": "1.2.3.4"
    }
    resp = client.post("/api/v1/strategies/generate", json=payload)
    assert resp.status_code == 200
    data = resp.json()
    assert data["incident_id"] == "API-TEST-INC"
    assert data["candidate_count"] >= 2
    assert data["execution_mode"] == "SIMULATED_ONLY"
    assert len(data["strategies"]) >= 2
