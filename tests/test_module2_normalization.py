"""
Unit tests for Module 2: Log Normalization
------------------------------------------
Verifies data sanitization, column header cleanup, and NaN/inf handling.
"""

import numpy as np
import pandas as pd
from src.module2_normalization.normalizer import LogNormalizer

def test_clean_column_names():
    norm = LogNormalizer()
    df = pd.DataFrame({" Destination Port ": [80], " Flow Duration ": [100]})
    df_clean = norm.clean_column_names(df)
    assert list(df_clean.columns) == ["Destination Port", "Flow Duration"]

def test_standardize_labels():
    norm = LogNormalizer()
    labels = pd.Series(["BENIGN", "DoS Hulk", "PortScan", "FTP-Patator", "Bot"])
    standardized = list(norm.standardize_labels(labels))
    assert standardized == ["BENIGN", "DoS", "PortScan", "BruteForce", "Botnet"]

def test_clean_numerical_values_handles_inf_and_nan():
    norm = LogNormalizer()
    df = pd.DataFrame({
        "Flow Bytes/s": [100.0, np.inf, np.nan, 300.0],
        "Flow Packets/s": [-np.inf, 50.0, 150.0, np.nan]
    })
    df_clean = norm.clean_numerical_values(df)
    assert not np.isinf(df_clean.to_numpy()).any()
    assert not np.isnan(df_clean.to_numpy()).any()
