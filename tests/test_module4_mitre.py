"""
Module 4: MITRE ATT&CK Context Analysis Test Suite
--------------------------------------------------
Validates:
1. MITRE ATT&CK mapping schema & completeness
2. Contextual enrichment for dataset and specification attack types
3. Decoupling: Benign traffic is not assigned an adversary technique
4. Alias normalization and case-insensitivity
5. Graceful fallback for unmapped attack categories
6. End-to-end log telemetry analysis pipeline with MITRE enrichment
7. MongoDB incident persistence of MITRE context
8. REST API endpoints for MITRE technique catalog
"""

import json
import uuid
import pytest
from fastapi.testclient import TestClient
from backend.main import app
from src.module4_mitre.mitre_analyzer import MitreContextAnalyzer, get_mitre_analyzer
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
# 1. Mapping Structure & Validation Tests
# ----------------------------------------------------------------------
def test_mitre_mapping_file_structure():
    analyzer = MitreContextAnalyzer()
    mappings = analyzer.get_all_mappings()
    assert len(mappings) >= 8

    required_fields = ["attack_type", "tactic", "tactic_id", "technique_id", "technique_name", "description"]
    for attack, details in mappings.items():
        for field in required_fields:
            assert field in details, f"Field '{field}' missing for mapped attack '{attack}'"
            assert details[field] is not None, f"Field '{field}' is null for mapped attack '{attack}'"

# ----------------------------------------------------------------------
# 2. Enrichment for Primary Dataset Attack Classes
# ----------------------------------------------------------------------
def test_enrich_primary_dataset_attacks():
    analyzer = get_mitre_analyzer()

    # DoS
    dos_ctx = analyzer.enrich_threat("DoS", prediction="Malicious")
    assert dos_ctx is not None
    assert dos_ctx["tactic"] == "Impact"
    assert dos_ctx["technique_id"] == "T1498"
    assert "Denial of Service" in dos_ctx["technique_name"]
    assert dos_ctx["mapping_confidence"] == "DETERMINISTIC_MAPPING"

    # PortScan
    ps_ctx = analyzer.enrich_threat("PortScan", prediction="Malicious")
    assert ps_ctx is not None
    assert ps_ctx["tactic"] == "Discovery"
    assert ps_ctx["technique_id"] == "T1046"
    assert "Discovery" in ps_ctx["technique_name"]

    # BruteForce
    bf_ctx = analyzer.enrich_threat("BruteForce", prediction="Malicious")
    assert bf_ctx is not None
    assert bf_ctx["tactic"] == "Credential Access"
    assert bf_ctx["technique_id"] == "T1110"

    # Botnet
    bot_ctx = analyzer.enrich_threat("Botnet", prediction="Malicious")
    assert bot_ctx is not None
    assert bot_ctx["tactic"] == "Command and Control"
    assert bot_ctx["technique_id"] == "T1071"

# ----------------------------------------------------------------------
# 3. Enrichment for Demonstration / Specification Attack Classes
# ----------------------------------------------------------------------
def test_enrich_specification_demonstration_attacks():
    analyzer = get_mitre_analyzer()

    # Phishing -> Initial Access (T1566)
    phishing = analyzer.enrich_threat("Phishing", prediction="Malicious")
    assert phishing is not None
    assert phishing["tactic"] == "Initial Access"
    assert phishing["technique_id"] == "T1566"

    # Privilege Escalation -> Privilege Escalation (T1068)
    priv_esc = analyzer.enrich_threat("Privilege Escalation", prediction="Malicious")
    assert priv_esc is not None
    assert priv_esc["tactic"] == "Privilege Escalation"
    assert priv_esc["technique_id"] == "T1068"

    # Lateral Movement -> Lateral Movement (T1021)
    lateral = analyzer.enrich_threat("Lateral Movement", prediction="Malicious")
    assert lateral is not None
    assert lateral["tactic"] == "Lateral Movement"
    assert lateral["technique_id"] == "T1021"

    # Ransomware Encryption -> Impact (T1486)
    ransom = analyzer.enrich_threat("Ransomware", prediction="Malicious")
    assert ransom is not None
    assert ransom["tactic"] == "Impact"
    assert ransom["technique_id"] == "T1486"

# ----------------------------------------------------------------------
# 4. Strict Decoupling: Benign Events Are NOT Enriched
# ----------------------------------------------------------------------
def test_benign_traffic_not_assigned_mitre_technique():
    analyzer = get_mitre_analyzer()

    # Case 1: Prediction is Benign
    ctx1 = analyzer.enrich_threat("DoS", prediction="Benign")
    assert ctx1 is None

    # Case 2: Label is BENIGN
    ctx2 = analyzer.enrich_threat("BENIGN", prediction="Malicious")
    assert ctx2 is None

    ctx3 = analyzer.enrich_threat("BENIGN", prediction="Benign")
    assert ctx3 is None

# ----------------------------------------------------------------------
# 5. Alias Normalization & Case Insensitivity
# ----------------------------------------------------------------------
def test_alias_and_case_insensitivity():
    analyzer = get_mitre_analyzer()

    # Password Guessing -> BruteForce
    pg_ctx = analyzer.enrich_threat("Password Guessing", prediction="Malicious")
    assert pg_ctx is not None
    assert pg_ctx["technique_id"] == "T1110"

    # Upper/lower variations
    assert analyzer.enrich_threat("dos", prediction="Malicious")["technique_id"] == "T1498"
    assert analyzer.enrich_threat("portscan", prediction="Malicious")["technique_id"] == "T1046"
    assert analyzer.enrich_threat("PORT SCAN", prediction="Malicious")["technique_id"] == "T1046"
    assert analyzer.enrich_threat("Ransomware Encryption", prediction="Malicious")["technique_id"] == "T1486"

# ----------------------------------------------------------------------
# 6. Unmapped Category Fallback
# ----------------------------------------------------------------------
def test_unmapped_attack_fallback():
    analyzer = get_mitre_analyzer()
    unmapped = analyzer.enrich_threat("CustomZeroDayAttack", prediction="Malicious")
    assert unmapped is not None
    assert unmapped["tactic"] == "Unknown"
    assert unmapped["technique_id"] == "T_UNKNOWN"
    assert unmapped["mapping_confidence"] == "FALLBACK"

# ----------------------------------------------------------------------
# 7. End-to-End Pipeline & MongoDB Persistence
# ----------------------------------------------------------------------
def test_logs_analyze_pipeline_enriches_and_persists_mitre(client, authentic_samples):
    unique_event_id = f"mitre-test-{uuid.uuid4().hex[:8]}"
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

    # Verify Response contains MITRE context
    assert data["prediction"] == "Malicious"
    assert data["mitre_context"] is not None
    assert data["mitre_context"]["technique_id"] == "T1498"
    assert data["mitre_context"]["tactic"] == "Impact"
    assert "T1498" in data["analysis_summary"]

    # Verify MongoDB record holds mitre_info
    if db_manager.is_connected():
        persisted = IncidentService.get_incident_by_id(unique_event_id)
        assert persisted is not None
        assert persisted["mitre_info"] is not None
        assert persisted["mitre_info"]["technique_id"] == "T1498"
        assert persisted["mitre_info"]["tactic"] == "Impact"

def test_logs_analyze_pipeline_benign_has_no_mitre(client, authentic_samples):
    unique_event_id = f"benign-test-{uuid.uuid4().hex[:8]}"
    payload = {
        "event_id": unique_event_id,
        "source_ip": "192.168.1.15",
        "destination_ip": "10.0.0.1",
        "destination_port": 443,
        "protocol": "TCP",
        "features": authentic_samples["BENIGN"],
        "threshold": 0.50
    }

    response = client.post("/api/v1/logs/analyze", json=payload)
    assert response.status_code == 200
    data = response.json()

    assert data["prediction"] == "Benign"
    assert data["mitre_context"] is None

# ----------------------------------------------------------------------
# 8. MITRE Catalog REST API Endpoints
# ----------------------------------------------------------------------
def test_mitre_api_catalog_endpoints(client):
    # Catalog list
    resp = client.get("/api/v1/mitre/mappings")
    assert resp.status_code == 200
    catalog = resp.json()
    assert "DoS" in catalog
    assert "PortScan" in catalog
    assert "BruteForce" in catalog

    # Specific category lookup
    resp_dos = client.get("/api/v1/mitre/mappings/DoS")
    assert resp_dos.status_code == 200
    dos_data = resp_dos.json()
    assert dos_data["technique_id"] == "T1498"
    assert dos_data["tactic"] == "Impact"

    # Specific alias lookup
    resp_alias = client.get("/api/v1/mitre/mappings/Password Guessing")
    assert resp_alias.status_code == 200
    assert resp_alias.json()["technique_id"] == "T1110"

    # Non-existent category lookup
    resp_404 = client.get("/api/v1/mitre/mappings/completely_imaginary_attack_xyz")
    assert resp_404.status_code == 404
