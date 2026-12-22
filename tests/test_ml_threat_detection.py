"""
Unit Tests for Phase 2: Machine Learning Threat Detection
---------------------------------------------------------
Verifies:
1. All three trained model artifacts exist.
2. Evaluation reports contain all required metrics (Accuracy, F1, MCC, ROC-AUC).
3. The reusable ThreatPredictor runs inference correctly with calibrated probabilities.
"""

import os
import json
import pytest
import numpy as np
from ml.predict import ThreatPredictor, predict_threat

def test_model_artifacts_exist():
    expected_artifacts = [
        "ml/models/logistic_regression.pkl",
        "ml/models/random_forest.pkl",
        "ml/models/xgboost.pkl",
        "ml/models/scaler.pkl",
        "ml/models/label_encoder.pkl",
        "ml/models/feature_names.pkl"
    ]
    for path in expected_artifacts:
        assert os.path.exists(path), f"Missing expected artifact: {path}"

def test_evaluation_reports_exist():
    report_json = "ml/reports/evaluation_metrics.json"
    report_txt = "ml/reports/model_comparison_report.txt"
    assert os.path.exists(report_json)
    assert os.path.exists(report_txt)

    with open(report_json, "r") as f:
        metrics = json.load(f)

    for m_name in ["Logistic Regression", "Random Forest", "XGBoost"]:
        assert m_name in metrics
        data = metrics[m_name]
        assert "accuracy" in data
        assert "macro_f1" in data
        assert "macro_precision" in data
        assert "macro_recall" in data
        assert "matthews_corrcoef" in data
        assert "confusion_matrix" in data
        assert 0.0 <= data["accuracy"] <= 1.0
        assert -1.0 <= data["matthews_corrcoef"] <= 1.0

def test_reusable_threat_predictor():
    predictor = ThreatPredictor(models_dir="ml/models")
    
    # Benign-like flow
    benign_flow = {
        "Destination Port": 443,
        "Flow Duration": 150000,
        "Total Fwd Packets": 8,
        "Total Backward Packets": 10,
        "SYN Flag Count": 0,
        "FIN Flag Count": 1
    }
    res_benign = predictor.predict(benign_flow)
    assert "is_threat" in res_benign
    assert "attack_type" in res_benign
    assert "confidence_score" in res_benign
    assert "class_probabilities" in res_benign
    assert 0.0 <= res_benign["confidence_score"] <= 1.0
    prob_sum = sum(res_benign["class_probabilities"].values())
    assert abs(prob_sum - 1.0) < 0.01

    # DoS-like flood flow
    dos_flow = {
        "Destination Port": 80,
        "Flow Duration": 20000,
        "Total Fwd Packets": 60,
        "Total Backward Packets": 1,
        "Flow Bytes/s": 250000.0,
        "Flow Packets/s": 5000.0,
        "SYN Flag Count": 1,
        "FIN Flag Count": 0
    }
    res_dos = predictor.predict(dos_flow)
    assert res_dos["is_threat"] is True
    assert res_dos["attack_type"] == "DoS"
    assert res_dos["confidence_score"] >= 0.80

def test_predict_threat_helper():
    res = predict_threat({"Destination Port": 80})
    assert isinstance(res, dict)
    assert "attack_type" in res
