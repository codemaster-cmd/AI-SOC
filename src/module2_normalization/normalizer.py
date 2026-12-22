"""
Module 2: Log Normalization and Feature Extraction
--------------------------------------------------
Responsible for:
1. Cleaning whitespace from raw column names (a common CIC-IDS2017 issue).
2. Replacing infinite values (+inf / -inf) and imputing NaN values with medians.
3. Stripping non-generalizing identity columns (IPs, timestamps) to prevent data leakage.
4. Normalizing attack class labels (BENIGN, DoS, PortScan, BruteForce, Botnet).
5. Fitting and applying a StandardScaler for ML model consumption.
"""

import os
import joblib
import numpy as np
import pandas as pd
from typing import Tuple, List, Optional
from sklearn.preprocessing import StandardScaler, LabelEncoder
from src.common.logger import get_logger

logger = get_logger("Normalizer")

# Key feature columns used across CIC-IDS2017 network flows
RELEVANT_FEATURES = [
    "Destination Port",
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "Fwd Packet Length Max",
    "Fwd Packet Length Min",
    "Fwd Packet Length Mean",
    "Fwd Packet Length Std",
    "Bwd Packet Length Max",
    "Bwd Packet Length Min",
    "Bwd Packet Length Mean",
    "Bwd Packet Length Std",
    "Flow Bytes/s",
    "Flow Packets/s",
    "Flow IAT Mean",
    "Flow IAT Std",
    "Flow IAT Max",
    "Flow IAT Min",
    "Fwd IAT Mean",
    "Bwd IAT Mean",
    "FIN Flag Count",
    "SYN Flag Count",
    "RST Flag Count",
    "PSH Flag Count",
    "ACK Flag Count",
    "URG Flag Count",
    "Down/Up Ratio",
    "Average Packet Size",
    "Subflow Fwd Packets",
    "Subflow Fwd Bytes",
    "Subflow Bwd Packets",
    "Subflow Bwd Bytes",
    "Init_Win_bytes_forward",
    "Init_Win_bytes_backward",
    "act_data_pkt_fwd",
    "min_seg_size_forward"
]

class LogNormalizer:
    def __init__(self, scaler_path: str = "models/encoders/scaler.pkl",
                 label_encoder_path: str = "models/encoders/label_encoder.pkl"):
        self.scaler_path = scaler_path
        self.label_encoder_path = label_encoder_path
        self.scaler: Optional[StandardScaler] = None
        self.label_encoder: Optional[LabelEncoder] = None
        self.feature_names: List[str] = RELEVANT_FEATURES
        self.column_medians: dict = {}

    def clean_column_names(self, df: pd.DataFrame) -> pd.DataFrame:
        """Strip leading and trailing whitespace from CSV column names."""
        df.columns = [col.strip() for col in df.columns]
        return df

    def standardize_labels(self, label_series: pd.Series) -> pd.Series:
        """Map granular attack labels to broad categories (DoS, PortScan, BruteForce, Botnet, BENIGN)."""
        def map_label(lbl: str) -> str:
            lbl = str(lbl).strip()
            if lbl == "BENIGN":
                return "BENIGN"
            elif "DoS" in lbl or "Heartbleed" in lbl or "DDoS" in lbl:
                return "DoS"
            elif "PortScan" in lbl:
                return "PortScan"
            elif "Patator" in lbl or "BruteForce" in lbl or "Brute Force" in lbl or "SSH" in lbl or "FTP" in lbl:
                return "BruteForce"
            elif "Bot" in lbl or "Botnet" in lbl:
                return "Botnet"
            elif "Web" in lbl or "XSS" in lbl or "Sql" in lbl:
                return "WebAttack"
            else:
                return "DoS"  # Default threat category for unspecified attacks
        return label_series.apply(map_label)

    def clean_numerical_values(self, df: pd.DataFrame) -> pd.DataFrame:
        """Handle infinite and NaN values produced by division by zero in flow metrics."""
        df.replace([np.inf, -np.inf], np.nan, inplace=True)
        for col in df.columns:
            if df[col].dtype in [np.float64, np.int64, float, int]:
                median_val = df[col].median()
                if np.isnan(median_val):
                    median_val = 0.0
                self.column_medians[col] = median_val
                df[col] = df[col].fillna(median_val)
        return df

    def fit_transform(self, df: pd.DataFrame) -> Tuple[np.ndarray, np.ndarray]:
        """
        Fit scaler and label encoder on training dataframe and return transformed arrays.
        """
        df = self.clean_column_names(df)
        
        if "Label" not in df.columns:
            raise ValueError("Dataframe must contain 'Label' column.")
            
        y_raw = self.standardize_labels(df["Label"])
        
        available_features = [f for f in self.feature_names if f in df.columns]
        if not available_features:
            raise ValueError("None of the standard CIC-IDS2017 features were found in dataframe.")
        self.feature_names = available_features
        
        X_df = df[self.feature_names].copy()
        X_df = self.clean_numerical_values(X_df)
        
        # Fit Scaler
        self.scaler = StandardScaler()
        X_scaled = self.scaler.fit_transform(X_df)
        
        # Fit Label Encoder
        self.label_encoder = LabelEncoder()
        y_encoded = self.label_encoder.fit_transform(y_raw)
        
        # Persist encoders
        os.makedirs(os.path.dirname(self.scaler_path), exist_ok=True)
        joblib.dump(self.scaler, self.scaler_path)
        joblib.dump(self.label_encoder, self.label_encoder_path)
        joblib.dump(self.feature_names, "models/encoders/feature_names.pkl")
        joblib.dump(self.column_medians, "models/encoders/column_medians.pkl")
        
        logger.info(f"Fitted scaler and label encoder. Classes: {list(self.label_encoder.classes_)}")
        return X_scaled, y_encoded

    def transform_single_event(self, event_features: dict) -> np.ndarray:
        """
        Transform a single raw event dictionary into a scaled 2D numpy array for real-time inference.
        """
        if self.scaler is None:
            self.load_encoders()
            
        row_dict = {}
        for feature in self.feature_names:
            val = event_features.get(feature, self.column_medians.get(feature, 0.0))
            if val is None or np.isnan(val) or np.isinf(val):
                val = self.column_medians.get(feature, 0.0)
            row_dict[feature] = float(val)
            
        df_row = pd.DataFrame([row_dict], columns=self.feature_names)
        return self.scaler.transform(df_row)

    def load_encoders(self):
        """Load persisted scaler and label encoder from disk."""
        if os.path.exists(self.scaler_path) and os.path.exists(self.label_encoder_path):
            self.scaler = joblib.load(self.scaler_path)
            self.label_encoder = joblib.load(self.label_encoder_path)
            if os.path.exists("models/encoders/feature_names.pkl"):
                self.feature_names = joblib.load("models/encoders/feature_names.pkl")
            if os.path.exists("models/encoders/column_medians.pkl"):
                self.column_medians = joblib.load("models/encoders/column_medians.pkl")
            logger.info("Loaded pre-fitted scalers and label encoders.")
        else:
            raise FileNotFoundError("Scaler or LabelEncoder not found. Please run training pipeline first.")
