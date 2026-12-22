"""
Unit Tests for Threat Detection Engine
--------------------------------------
Tests the five required operational scenarios:
1. Valid input
2. Missing feature
3. Invalid feature type
4. Prediction generation
5. Probability output
"""

import json
import pytest
from datetime import datetime
from src.module3_detection.threat_detection_engine import ThreatDetectionEngine

@pytest.fixture(scope="module")
def engine():
    return ThreatDetectionEngine(models_dir="ml/models", default_threshold=0.50)

@pytest.fixture(scope="module")
def sample_events():
    with open("data/samples/sample_events.json", "r") as f:
        events = json.load(f)
    samples = {}
    for ev in events:
        lbl = ev.get("Label")
        if lbl not in samples:
            samples[lbl] = {k: v for k, v in ev.items() if k != "Label"}
    return samples

@pytest.fixture
def valid_benign_event(sample_events, engine):
    """Authentic benign network flow covering supported features."""
    raw = sample_events["BENIGN"]
    # Ensure all 36 features are present
    return {feat: float(raw.get(feat, engine.imputation_values.get(feat, 0.0))) for feat in engine.feature_names}

@pytest.fixture
def valid_dos_event(sample_events, engine):
    """Authentic DoS network flow covering supported features."""
    raw = sample_events["DoS"]
    return {feat: float(raw.get(feat, engine.imputation_values.get(feat, 0.0))) for feat in engine.feature_names}

# --------------------------------------------------------------------------
# Test 1: Valid Input Handling
# --------------------------------------------------------------------------
def test_valid_input(engine, valid_benign_event):
    result = engine.detect_threat(valid_benign_event)
    
    assert isinstance(result, dict)
    assert "prediction" in result
    assert "attack_probability" in result
    assert "model_version" in result
    assert "timestamp" in result
    assert "features" in result
    
    assert result["model_version"] == "xgboost_v1.0"
    assert result["prediction"] in ["Malicious", "Benign"]
    assert len(result["features"]) == len(engine.feature_names)
    
    # Verify ISO 8601 timestamp validity
    parsed_dt = datetime.fromisoformat(result["timestamp"])
    assert parsed_dt is not None

# --------------------------------------------------------------------------
# Test 2: Missing Feature Handling
# --------------------------------------------------------------------------
def test_missing_feature(engine, valid_benign_event):
    incomplete_event = valid_benign_event.copy()
    # Remove required features
    del incomplete_event["Destination Port"]
    del incomplete_event["Flow Duration"]
    
    # In strict mode, must raise ValueError
    with pytest.raises(ValueError) as excinfo:
        engine.detect_threat(incomplete_event, strict=True)
    assert "missing" in str(excinfo.value).lower()
    
    # In non-strict mode, gracefully imputes missing features without error
    result = engine.detect_threat(incomplete_event, strict=False)
    assert isinstance(result, dict)
    assert "Destination Port" in result["features"]

# --------------------------------------------------------------------------
# Test 3: Invalid Feature Type Handling
# --------------------------------------------------------------------------
def test_invalid_feature_type(engine, valid_benign_event):
    # Non-convertible string
    bad_event_str = valid_benign_event.copy()
    bad_event_str["Destination Port"] = "invalid_non_numeric_port"
    with pytest.raises(TypeError) as excinfo:
        engine.detect_threat(bad_event_str)
    assert "invalid type" in str(excinfo.value).lower()

    # Boolean type
    bad_event_bool = valid_benign_event.copy()
    bad_event_bool["SYN Flag Count"] = True
    with pytest.raises(TypeError) as excinfo:
        engine.detect_threat(bad_event_bool)
    assert "boolean" in str(excinfo.value).lower()

    # Non-dict event input
    with pytest.raises(TypeError):
        engine.detect_threat(["not", "a", "dict"])

# --------------------------------------------------------------------------
# Test 4: Prediction Generation & Thresholding
# --------------------------------------------------------------------------
def test_prediction_generation(engine, valid_benign_event, valid_dos_event):
    # Benign event should be predicted as Benign with attack probability < threshold
    res_benign = engine.detect_threat(valid_benign_event, threshold=0.50)
    assert res_benign["prediction"] == "Benign"
    assert res_benign["attack_category"] == "BENIGN"
    assert res_benign["attack_probability"] < 0.50

    # Malicious DoS event should be predicted as Malicious with attack probability >= threshold
    res_dos = engine.detect_threat(valid_dos_event, threshold=0.50)
    assert res_dos["prediction"] == "Malicious"
    assert res_dos["attack_category"] == "DoS"
    assert res_dos["attack_probability"] >= 0.50

    # Dynamic threshold verification
    # Extremely high threshold (0.99999) classifies as Benign unless certainty exceeds it
    res_high_thresh = engine.detect_threat(valid_dos_event, threshold=0.99999)
    if res_dos["attack_probability"] < 0.99999:
        assert res_high_thresh["prediction"] == "Benign"

# --------------------------------------------------------------------------
# Test 5: Probability Output & Calibration
# --------------------------------------------------------------------------
def test_probability_output(engine, valid_benign_event, valid_dos_event):
    res_benign = engine.detect_threat(valid_benign_event)
    res_dos = engine.detect_threat(valid_dos_event)
    
    # 1. Attack probability range
    assert 0.0 <= res_benign["attack_probability"] <= 1.0
    assert 0.0 <= res_dos["attack_probability"] <= 1.0

    # 2. Probability values are real (not hardcoded)
    assert res_benign["attack_probability"] != res_dos["attack_probability"]

    # 3. Class probabilities sum to ~1.0
    class_probs = res_benign["class_probabilities"]
    assert len(class_probs) == len(engine.class_names)
    assert set(class_probs.keys()) == set(engine.class_names)
    total_prob = sum(class_probs.values())
    assert abs(total_prob - 1.0) < 0.01

    # 4. Attack probability equals 1 - P(BENIGN)
    p_benign = class_probs["BENIGN"]
    expected_attack_prob = round(1.0 - p_benign, 4)
    assert abs(res_benign["attack_probability"] - expected_attack_prob) < 0.002
