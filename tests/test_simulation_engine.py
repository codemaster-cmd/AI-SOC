"""
Unit and Integration Tests for AI Response Simulation & Intelligent Decision Engine
----------------------------------------------------------------------------------
Verifies:
1. Security Effectiveness formulation: SE = (P + M + T) / 3
2. Business Impact calculation: BI = ((A + S + U + D) / 4) * DisruptionFactor
3. Decision Score formulation: DecisionScore = (w_SE * SE) - (w_BI * BI)
4. Ranking logic: candidates ranked strictly descending by Decision Score
5. Intelligent trade-off behavior: High-criticality assets favor targeted perimeter blocks
   over total host isolation due to operational disruption penalties
6. Safe execution guarantee: execution_mode == "SIMULATED_ONLY" and is_real_action is False
7. REST API Endpoints:
   - POST /api/v1/simulation/simulate
   - GET /api/v1/simulation/config
   - GET /api/v1/simulation/incident/{incident_id}
   - Integration with POST /api/v1/logs/analyze
"""

import json
import pytest
from fastapi.testclient import TestClient
from backend.main import app
from services.simulation_engine import (
    ResponseSimulationEngine,
    SimulationDossier,
    SimulationCandidate,
    get_simulation_engine
)
from services.response_strategy import (
    ResponseStrategy,
    get_strategy_generator
)
from services.business_impact import (
    AssetMetadata,
    get_bia_analyzer
)

@pytest.fixture
def client():
    return TestClient(app)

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
def sim_engine():
    return ResponseSimulationEngine(default_w_se=0.6, default_w_bi=0.4)

@pytest.fixture
def db_asset():
    """High-criticality transaction database (Payment DB)."""
    return AssetMetadata(
        asset_id="ASSET-PROD-DB-01",
        asset_name="Primary Payment & Transaction Database",
        asset_type="Database",
        ip_address="192.168.10.50",
        asset_criticality=95.0,
        service_importance=95.0,
        active_user_count_score=90.0,
        infrastructure_dependency=90.0
    )

@pytest.fixture
def sandbox_asset():
    """Zero-disruption research sandbox."""
    return AssetMetadata(
        asset_id="ASSET-DEV-SANDBOX-01",
        asset_name="Security Research Sandbox VM",
        asset_type="VirtualMachine",
        ip_address="192.168.99.10",
        asset_criticality=0.0,
        service_importance=0.0,
        active_user_count_score=0.0,
        infrastructure_dependency=0.0
    )

@pytest.fixture
def sample_strategies():
    generator = get_strategy_generator()
    block_ip = generator.get_strategy_by_id("STRAT-BLOCK-IP")
    rate_limit = generator.get_strategy_by_id("STRAT-RATE-LIMIT")
    isolate_host = generator.get_strategy_by_id("STRAT-ISOLATE-HOST")
    return [block_ip, rate_limit, isolate_host]

# ======================================================================
# 1. Security Effectiveness (SE) Formula Verification
# ======================================================================
def test_security_effectiveness_calculation(sim_engine):
    """
    Verify SE = (P + M + T) / 3
    Using STRAT-BLOCK-IP:
    P = 0.88 * 100 = 88.0
    M = 85.0
    T = 90.0
    SE = (88.0 + 85.0 + 90.0) / 3 = 263.0 / 3 = 87.67
    """
    generator = get_strategy_generator()
    block_ip = generator.get_strategy_by_id("STRAT-BLOCK-IP")
    assert block_ip is not None

    se_score, components = sim_engine.calculate_security_effectiveness(block_ip)
    expected_se = round((88.0 + 85.0 + 90.0) / 3.0, 2)
    assert se_score == expected_se
    assert components["P_stopping_probability"] == 88.0
    assert components["M_mitigation_strength"] == 85.0
    assert components["T_containment_capability"] == 90.0

def test_security_effectiveness_isolate_host(sim_engine):
    """
    Using STRAT-ISOLATE-HOST:
    P = 0.95 * 100 = 95.0
    M = 98.0
    T = 100.0
    SE = (95.0 + 98.0 + 100.0) / 3 = 293.0 / 3 = 97.67
    """
    generator = get_strategy_generator()
    isolate_host = generator.get_strategy_by_id("STRAT-ISOLATE-HOST")
    assert isolate_host is not None

    se_score, components = sim_engine.calculate_security_effectiveness(isolate_host)
    expected_se = round((95.0 + 98.0 + 100.0) / 3.0, 2)
    assert se_score == expected_se
    assert se_score == 97.67

# ======================================================================
# 2. Business Impact (BI) Formula Verification
# ======================================================================
def test_business_impact_with_disruption_factors(sim_engine, db_asset):
    """
    Verify BI_base = (95 + 95 + 90 + 90) / 4 = 92.50
    BLOCK_IP factor = 0.05 => BI = 92.50 * 0.05 = 4.63
    ISOLATE_HOST factor = 1.00 => BI = 92.50 * 1.00 = 92.50
    MONITOR_ONLY factor = 0.00 => BI = 92.50 * 0.00 = 0.00
    """
    generator = get_strategy_generator()
    block_ip = generator.get_strategy_by_id("STRAT-BLOCK-IP")
    isolate_host = generator.get_strategy_by_id("STRAT-ISOLATE-HOST")
    monitor_only = generator.get_strategy_by_id("STRAT-MONITOR-ONLY")

    # BLOCK_IP on DB
    bi_block, comp_block, factor_block = sim_engine.calculate_strategy_business_impact(
        asset=db_asset, strategy=block_ip, apply_disruption_factor=True
    )
    assert factor_block == 0.05
    assert comp_block["base_asset_bi"] == 92.50
    assert bi_block == round(92.50 * 0.05, 2)  # 4.63

    # ISOLATE_HOST on DB
    bi_isolate, comp_isolate, factor_isolate = sim_engine.calculate_strategy_business_impact(
        asset=db_asset, strategy=isolate_host, apply_disruption_factor=True
    )
    assert factor_isolate == 1.00
    assert bi_isolate == 92.50

    # MONITOR_ONLY on DB
    bi_mon, comp_mon, factor_mon = sim_engine.calculate_strategy_business_impact(
        asset=db_asset, strategy=monitor_only, apply_disruption_factor=True
    )
    assert factor_mon == 0.00
    assert bi_mon == 0.00

def test_business_impact_without_disruption_factor(sim_engine, db_asset):
    """When apply_disruption_factor=False, BI must equal raw base asset impact."""
    generator = get_strategy_generator()
    block_ip = generator.get_strategy_by_id("STRAT-BLOCK-IP")

    bi, comp, factor = sim_engine.calculate_strategy_business_impact(
        asset=db_asset, strategy=block_ip, apply_disruption_factor=False
    )
    assert factor == 1.0
    assert bi == 92.50

# ======================================================================
# 3. Decision Score Formula Verification
# ======================================================================
def test_decision_score_calculation(sim_engine):
    """
    DecisionScore = (w_SE * SE) - (w_BI * BI)
    w_SE = 0.6, w_BI = 0.4
    SE = 87.67, BI = 4.63:
    Score = (0.6 * 87.67) - (0.4 * 4.63) = 52.602 - 1.852 = 50.75
    """
    score = sim_engine.calculate_decision_score(
        security_effectiveness=87.67,
        business_impact=4.63
    )
    expected_score = round((0.6 * 87.67) - (0.4 * 4.63), 2)
    assert score == expected_score
    assert score == 50.75

def test_decision_score_custom_weights(sim_engine):
    """Verify custom weights override defaults."""
    score = sim_engine.calculate_decision_score(
        security_effectiveness=100.0,
        business_impact=50.0,
        w_se=0.8,
        w_bi=0.2
    )
    # (0.8 * 100) - (0.2 * 50) = 80 - 10 = 70.0
    assert score == 70.0

# ======================================================================
# 4. Intelligent Decision Trade-off & Ranking Test
# ======================================================================
def test_high_criticality_asset_recommends_block_ip_over_isolate_host(sim_engine, db_asset, sample_strategies):
    """
    Key Decision Engine requirement:
    On a mission-critical database (BI_base=92.5):
    - BLOCK_IP: SE=87.67, BI=4.63 => DecisionScore=50.75
    - ISOLATE_HOST: SE=97.67, BI=92.50 => DecisionScore=(0.6*97.67)-(0.4*92.50)=58.60-37.00=21.60
    Therefore BLOCK_IP must be ranked #1 and marked is_recommended=True.
    """
    dossier = sim_engine.simulate_and_rank(
        incident={"incident_id": "TEST-01", "attack_type": "DoS"},
        asset=db_asset,
        candidate_strategies=sample_strategies
    )

    assert isinstance(dossier, SimulationDossier)
    table = dossier.candidate_comparison_table
    assert len(table) == 3

    # Verify descending sort order
    scores = [row.decision_score for row in table]
    assert scores == sorted(scores, reverse=True)

    # Rank 1 must be BLOCK_IP
    rank_1 = table[0]
    assert rank_1.rank == 1
    assert rank_1.strategy_id == "STRAT-BLOCK-IP"
    assert rank_1.is_recommended is True
    assert rank_1.decision_score == 50.75

    # ISOLATE_HOST must be penalized for disruption
    isolate_row = next(r for r in table if r.strategy_id == "STRAT-ISOLATE-HOST")
    assert isolate_row.is_recommended is False
    assert isolate_row.decision_score < rank_1.decision_score

    # Check dossier recommendation pointers
    assert dossier.recommended_strategy_id == "STRAT-BLOCK-IP"
    assert dossier.recommended_action_type == "BLOCK_IP"
    assert "Perimeter Firewall Source IP Block" in dossier.recommendation_summary

def test_sandbox_asset_favors_isolate_host_when_disruption_is_minimal(sim_engine, sandbox_asset, sample_strategies):
    """
    On a disposable sandbox (BI_base=11.25):
    - ISOLATE_HOST disruption is minimal: BI = 11.25 * 1.0 = 11.25
    - SE=97.67 => DecisionScore = (0.6 * 97.67) - (0.4 * 11.25) = 58.60 - 4.50 = 54.10
    - BLOCK_IP: SE=87.67, BI = 11.25 * 0.05 = 0.56 => DecisionScore = (0.6 * 87.67) - (0.4 * 0.56) = 52.60 - 0.22 = 52.38
    ISOLATE_HOST achieves superior containment with negligible operational penalty!
    """
    dossier = sim_engine.simulate_and_rank(
        incident={"incident_id": "TEST-02", "attack_type": "Botnet"},
        asset=sandbox_asset,
        candidate_strategies=sample_strategies
    )
    table = dossier.candidate_comparison_table
    # Top rank should be ISOLATE_HOST on disposable sandbox
    assert table[0].strategy_id == "STRAT-ISOLATE-HOST"
    assert table[0].is_recommended is True
    assert dossier.recommended_strategy_id == "STRAT-ISOLATE-HOST"

# ======================================================================
# 5. Safety & Academic Disclaimer Guarantees
# ======================================================================
def test_simulated_only_safety_guarantees(sim_engine, db_asset, sample_strategies):
    """Verifies all output rows enforce SIMULATED_ONLY execution and academic disclaimers."""
    dossier = sim_engine.simulate_and_rank(
        incident={"incident_id": "TEST-SAFE", "attack_type": "BruteForce"},
        asset=db_asset,
        candidate_strategies=sample_strategies
    )
    assert dossier.is_academic_prototype is True
    assert "ACADEMIC PROTOTYPE NOTICE" in dossier.disclaimer

    for row in dossier.candidate_comparison_table:
        assert row.execution_mode == "SIMULATED_ONLY"
        assert row.is_real_action is False
        assert len(row.simulated_command) > 0

# ======================================================================
# 6. REST API Endpoint Tests
# ======================================================================
def test_api_simulation_config(client):
    """GET /api/v1/simulation/config returns expected mathematical structure."""
    response = client.get("/api/v1/simulation/config")
    assert response.status_code == 200
    data = response.json()
    assert data["is_academic_prototype"] is True
    assert data["default_weights"]["w_SE"] == 0.6
    assert data["default_weights"]["w_BI"] == 0.4
    assert "SE = (P + M + T) / 3" in data["formulas"]["security_effectiveness"]
    assert "DecisionScore" in data["formulas"]["decision_score"]
    assert "BLOCK_IP" in data["action_disruption_factors"]
    assert data["execution_mode"] == "SIMULATED_ONLY"

def test_api_simulation_simulate_endpoint(client):
    """POST /api/v1/simulation/simulate evaluates and ranks candidates."""
    payload = {
        "incident_id": "INC-TEST-API-01",
        "attack_type": "DoS",
        "destination_ip": "192.168.10.50",  # Resolves to Payment DB
        "destination_port": 80,
        "w_se": 0.6,
        "w_bi": 0.4
    }
    response = client.post("/api/v1/simulation/simulate", json=payload)
    assert response.status_code == 200
    data = response.json()

    assert data["incident_id"] == "INC-TEST-API-01"
    assert data["attack_type"] == "DoS"
    assert data["recommended_strategy_id"] == "STRAT-BLOCK-IP"
    assert len(data["candidate_comparison_table"]) >= 2
    assert data["candidate_comparison_table"][0]["rank"] == 1
    assert data["candidate_comparison_table"][0]["is_recommended"] is True

def test_api_simulation_simulate_custom_weights(client):
    """POST /api/v1/simulation/simulate respects custom weights."""
    payload = {
        "incident_id": "INC-TEST-CUSTOM-WEIGHTS",
        "attack_type": "PortScan",
        "destination_ip": "10.0.0.1",
        "w_se": 0.9,
        "w_bi": 0.1
    }
    response = client.post("/api/v1/simulation/simulate", json=payload)
    assert response.status_code == 200
    data = response.json()
    assert data["weights_applied"]["w_SE"] == 0.9
    assert data["weights_applied"]["w_BI"] == 0.1

def test_api_simulation_for_persisted_incident(client, authentic_samples):
    """
    End-to-End Test:
    1. Send DoS telemetry to /api/v1/logs/analyze
    2. Confirm simulation_results, recommended_response, and decision_score are returned
    3. Query /api/v1/simulation/incident/{incident_id}
    """
    payload = {
        "source_ip": "172.16.0.4",
        "destination_ip": "192.168.10.50",
        "destination_port": 80,
        "protocol": "TCP",
        "features": authentic_samples["DoS"],
        "threshold": 0.50
    }
    analyze_resp = client.post("/api/v1/logs/analyze", json=payload)
    assert analyze_resp.status_code == 200
    log_data = analyze_resp.json()

    assert log_data["prediction"] == "Malicious"
    assert log_data["recommended_response"] is not None
    assert log_data["recommended_response"]["rank"] == 1
    assert log_data["decision_score"] is not None
    assert isinstance(log_data["simulation_results"], list)
    assert len(log_data["simulation_results"]) >= 2

    # Query the simulation dossier for the persisted incident
    event_id = log_data["event_id"]
    sim_resp = client.get(f"/api/v1/simulation/incident/{event_id}")
    assert sim_resp.status_code == 200
    sim_data = sim_resp.json()
    assert sim_data["recommended_strategy_id"] == log_data["recommended_response"]["strategy_id"]
