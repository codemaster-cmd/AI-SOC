"""
Dataset Preprocessing Module
----------------------------
Responsible for:
1. Removing duplicate rows.
2. Handling infinite values (+/- inf) and missing values (NaN) with robust imputation.
3. Dropping non-generalizing identity columns (IPs, timestamps, IDs) and zero-variance columns.
4. Encoding any non-numeric categorical feature columns.
5. Separating input feature matrix X from target labels y.
"""

import numpy as np
import pandas as pd
from typing import Tuple, List, Dict, Any, Optional
from src.common.logger import get_logger

logger = get_logger("Preprocessor")

class Preprocessor:
    def __init__(self, irrelevant_columns: Optional[List[str]] = None,
                 target_column: str = "Label",
                 impute_strategy: str = "median"):
        self.irrelevant_columns = irrelevant_columns or [
            "Flow ID", "Source IP", "Src IP", "Destination IP", "Dst IP",
            "Timestamp", "Source Port", "Src Port", "External IP"
        ]
        self.target_column = target_column
        self.impute_strategy = impute_strategy
        self.feature_imputation_values: Dict[str, float] = {}
        self.dropped_columns: List[str] = []
        self.categorical_encoders: Dict[str, Any] = {}

    def remove_duplicates(self, df: pd.DataFrame) -> pd.DataFrame:
        """Identify and drop exact duplicate records."""
        initial_count = len(df)
        df_cleaned = df.drop_duplicates().copy()
        dropped_count = initial_count - len(df_cleaned)
        logger.info(f"Duplicate removal: Dropped {dropped_count:,} duplicate rows ({initial_count:,} -> {len(df_cleaned):,}).")
        return df_cleaned

    def clean_column_names(self, df: pd.DataFrame) -> pd.DataFrame:
        """Strip whitespaces from column headers."""
        df.columns = [str(col).strip() for col in df.columns]
        return df

    def remove_irrelevant_columns(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Drop non-generalizing identity columns (IPs, Timestamps, Flow IDs)
        and zero-variance (constant) columns that provide zero predictive value.
        """
        cols_to_drop = []
        
        # 1. Match configured irrelevant/socket columns
        for col in df.columns:
            if col.lower() in [irr.lower() for irr in self.irrelevant_columns]:
                cols_to_drop.append(col)

        # 2. Check for constant / zero-variance columns (excluding target)
        for col in df.columns:
            if col != self.target_column and col not in cols_to_drop:
                if df[col].nunique(dropna=False) <= 1:
                    cols_to_drop.append(col)

        if cols_to_drop:
            logger.info(f"Dropping {len(cols_to_drop)} non-predictive/constant columns: {cols_to_drop}")
            df_reduced = df.drop(columns=cols_to_drop).copy()
            self.dropped_columns = cols_to_drop
            return df_reduced
        return df

    def handle_missing_and_inf(self, df: pd.DataFrame, is_train: bool = True) -> pd.DataFrame:
        """
        Replace +/- infinity with NaN, then impute NaN values.
        If is_train=True, computes imputation statistics and stores them.
        If is_train=False, reuses training statistics to prevent data leakage.
        """
        df_clean = df.copy()
        numeric_cols = df_clean.select_dtypes(include=[np.number]).columns
        
        # Replace inf with NaN
        df_clean[numeric_cols] = df_clean[numeric_cols].replace([np.inf, -np.inf], np.nan)
        
        for col in numeric_cols:
            if is_train:
                if self.impute_strategy == "mean":
                    val = df_clean[col].mean()
                elif self.impute_strategy == "zero":
                    val = 0.0
                else:  # median
                    val = df_clean[col].median()
                if pd.isna(val) or np.isinf(val):
                    val = 0.0
                self.feature_imputation_values[col] = float(val)
            
            fill_val = self.feature_imputation_values.get(col, 0.0)
            df_clean[col] = df_clean[col].fillna(fill_val)

        nan_remaining = df_clean[numeric_cols].isna().sum().sum()
        logger.info(f"Inf/NaN handling (is_train={is_train}): Cleaned numeric columns. Remaining NaNs: {nan_remaining}.")
        return df_clean

    def separate_features_and_target(self, df: pd.DataFrame) -> Tuple[pd.DataFrame, pd.Series]:
        """Separate feature matrix X from target vector y."""
        # Find target column case-insensitively
        target_col_found = None
        for col in df.columns:
            if col.strip().lower() == self.target_column.lower():
                target_col_found = col
                break
                
        if not target_col_found:
            raise KeyError(f"Target column '{self.target_column}' not found in DataFrame columns: {list(df.columns)}")

        y = df[target_col_found].astype(str).str.strip()
        X = df.drop(columns=[target_col_found]).copy()
        
        # Encode any remaining categorical columns in X
        for col in X.columns:
            if X[col].dtype == object or X[col].dtype.name == "category":
                logger.info(f"Encoding categorical feature column: '{col}'")
                X[col] = pd.factorize(X[col])[0]
                
        logger.info(f"Separated features and target. X shape: {X.shape}, y shape: {y.shape}")
        return X, y
