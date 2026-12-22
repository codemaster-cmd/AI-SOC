"""
Unit tests for Module 2 (Log Normalization) and Module 3 (ML Threat Detection)
-----------------------------------------------------------------------------
Verifies that:
1. The trained model and preprocessors load cleanly.
2. Inference correctly identifies Benign, DoS, PortScan, and BruteForce flows.
3. Feature contributions (explainability) are calculated.
4. Probabilities are well-calibrated (0.0 to 1.0).
"""

import os
import json
import pytest
import pandas as pd
from src.module3_detection.predictor import ThreatPredictor
from src.module2_normalization.normalizer import LogNormalizer

@pytest.fixture(scope="session")
def predictor():
    return ThreatPredictor()

@pytest.fixture(scope="session")
def dataset_samples():
    df = pd.read_csv("data/processed/cicids2017_clean.csv")
    samples = {}
    for label in ["BENIGN", "DoS", "PortScan", "BruteForce", "Botnet"]:
        subset = df[df["Label"] == label]
        if not subset.empty:
            samples[label] = subset.iloc[0].to_dict()
    return samples

def test_benign_prediction(predictor, dataset_samples):
    benign_sample = dataset_samples.get("BENIGN")
    assert benign_sample is not None
    result = predictor.predict(benign_sample)
    assert result.attack_type == "BENIGN"
    assert result.is_threat is False
    assert 0.0 <= result.confidence_score <= 1.0
    assert result.feature_contributions is not None
    assert len(result.feature_contributions) > 0

def test_dos_prediction(predictor, dataset_samples):
    dos_sample = dataset_samples.get("DoS")
    assert dos_sample is not None
    result = predictor.predict(dos_sample)
    assert result.is_threat is True
    assert result.attack_type == "DoS"
    assert result.confidence_score >= 0.80

def test_portscan_prediction(predictor, dataset_samples):
    portscan_sample = dataset_samples.get("PortScan")
    assert portscan_sample is not None
    result = predictor.predict(portscan_sample)
    assert result.is_threat is True
    assert result.attack_type == "PortScan"
    assert result.confidence_score >= 0.80

def test_bruteforce_prediction(predictor, dataset_samples):
    bf_sample = dataset_samples.get("BruteForce")
    assert bf_sample is not None
    result = predictor.predict(bf_sample)
    assert result.is_threat is True
    assert result.attack_type == "BruteForce"
    assert result.confidence_score >= 0.80

def test_botnet_prediction(predictor, dataset_samples):
    bot_sample = dataset_samples.get("Botnet")
    assert bot_sample is not None
    result = predictor.predict(bot_sample)
    assert result.is_threat is True
    assert result.attack_type == "Botnet"
    assert result.confidence_score >= 0.80

def test_normalizer_single_vector_shape():
    norm = LogNormalizer()
    norm.load_encoders()
    test_dict = {"Destination Port": 80, "Flow Duration": 1000}
    vec = norm.transform_single_event(test_dict)
    assert vec.shape == (1, len(norm.feature_names))
