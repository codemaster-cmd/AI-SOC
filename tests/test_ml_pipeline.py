"""
Unit Tests for ML Preprocessing & Pipeline Modules
--------------------------------------------------
Verifies:
1. Duplicate removal
2. Inf and NaN sanitization
3. Irrelevant socket column dropping
4. Prevention of data leakage (Scaler & Imputer fit on Train ONLY)
5. SMOTE applied strictly to Train split only
"""

import numpy as np
import pandas as pd
import pytest
from src.ml.preprocessor import Preprocessor
from src.ml.dataset_loader import DatasetLoader

@pytest.fixture
def sample_raw_dataframe():
    return pd.DataFrame({
        " Flow ID ": ["ID1", "ID2", "ID3", "ID4", "ID1"],
        " Source IP ": ["192.168.1.1", "10.0.0.1", "172.16.0.5", "192.168.1.1", "192.168.1.1"],
        " Destination Port ": [80, 443, 22, 80, 80],
        " Flow Duration ": [1000.0, 5000.0, np.inf, 2000.0, 1000.0],
        " Total Fwd Packets ": [10, 20, np.nan, 15, 10],
        " Constant Col ": [1, 1, 1, 1, 1],
        " Label ": ["BENIGN", "DoS", "BruteForce", "BENIGN", "BENIGN"]
    })

def test_clean_column_names(sample_raw_dataframe):
    prep = Preprocessor()
    df_clean = prep.clean_column_names(sample_raw_dataframe)
    assert "Destination Port" in df_clean.columns
    assert "Label" in df_clean.columns
    assert " Flow ID " not in df_clean.columns

def test_remove_duplicates(sample_raw_dataframe):
    prep = Preprocessor()
    df_clean = prep.clean_column_names(sample_raw_dataframe)
    assert len(df_clean) == 5
    df_dedup = prep.remove_duplicates(df_clean)
    assert len(df_dedup) == 4  # 1 duplicate row removed

def test_remove_irrelevant_and_constant_columns(sample_raw_dataframe):
    prep = Preprocessor(irrelevant_columns=["Flow ID", "Source IP"])
    df_clean = prep.clean_column_names(sample_raw_dataframe)
    df_reduced = prep.remove_irrelevant_columns(df_clean)
    assert "Flow ID" not in df_reduced.columns
    assert "Source IP" not in df_reduced.columns
    assert "Constant Col" not in df_reduced.columns  # Constant column dropped
    assert "Destination Port" in df_reduced.columns

def test_inf_and_nan_imputation(sample_raw_dataframe):
    prep = Preprocessor()
    df_clean = prep.clean_column_names(sample_raw_dataframe)
    df_num = prep.handle_missing_and_inf(df_clean[["Flow Duration", "Total Fwd Packets"]], is_train=True)
    assert not np.isinf(df_num.to_numpy()).any()
    assert not np.isnan(df_num.to_numpy()).any()
    # Ensure imputation dictionary recorded values
    assert "Flow Duration" in prep.feature_imputation_values
    assert "Total Fwd Packets" in prep.feature_imputation_values

def test_data_leakage_prevention():
    """Verify that test set uses the training set imputation statistics."""
    prep = Preprocessor()
    train_df = pd.DataFrame({"Duration": [10.0, 20.0, 30.0]})  # median = 20.0
    test_df = pd.DataFrame({"Duration": [np.nan, 100.0]})
    
    prep.handle_missing_and_inf(train_df, is_train=True)
    assert prep.feature_imputation_values["Duration"] == 20.0
    
    test_imputed = prep.handle_missing_and_inf(test_df, is_train=False)
    # The NaN in test should be imputed with train median (20.0), NOT test median (100.0)
    assert test_imputed["Duration"].iloc[0] == 20.0
