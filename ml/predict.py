"""
Inference & Prediction Module
-----------------------------
Provides a clean, reusable prediction interface for real-time security telemetry.
Uses the trained XGBoost model and pre-fitted preprocessing artifacts.

Outputs:
- is_threat: boolean
- attack_type: string (BENIGN, DoS, PortScan, BruteForce, Botnet)
- confidence_score: float (0.0 to 1.0)
- class_probabilities: per-class probability distribution
- top_features: top contributing feature importances (Explainable AI / viva defense)
"""

import os
import joblib
import numpy as np
import pandas as pd
from typing import Dict, Any, List, Optional
from src.common.logger import get_logger

logger = get_logger("ThreatPredictor")

class ThreatPredictor:
    def __init__(self, models_dir: str = "ml/models"):
        self.models_dir = models_dir
        self.model = None
        self.scaler = None
        self.label_encoder = None
        self.feature_names = []
        self.imputation_values = {}
        self.class_names = []
        self._load_artifacts()

    def _load_artifacts(self):
        """Loads model and preprocessing encoders from disk."""
        model_path = os.path.join(self.models_dir, "xgboost.pkl")
        scaler_path = os.path.join(self.models_dir, "scaler.pkl")
        le_path = os.path.join(self.models_dir, "label_encoder.pkl")
        fn_path = os.path.join(self.models_dir, "feature_names.pkl")
        imp_path = os.path.join(self.models_dir, "imputation_values.pkl")

        if not os.path.exists(model_path):
            raise FileNotFoundError(
                f"Model artifact '{model_path}' not found. Please run 'python -m ml.train' first."
            )

        self.model = joblib.load(model_path)
        self.scaler = joblib.load(scaler_path)
        self.label_encoder = joblib.load(le_path)
        self.feature_names = joblib.load(fn_path)
        if os.path.exists(imp_path):
            self.imputation_values = joblib.load(imp_path)

        self.class_names = list(self.label_encoder.classes_)
        logger.info(f"Loaded trained {type(self.model).__name__} from '{model_path}'.")
        logger.info(f"Loaded {len(self.feature_names)} features and {len(self.class_names)} classes: {self.class_names}")

    def preprocess_input(self, event_features: Dict[str, Any]) -> pd.DataFrame:
        """
        Validates, cleans, aligns, and scales arbitrary input feature dictionaries.
        Handles missing keys by imputing with training set medians.
        """
        row_dict = {}
        for feat in self.feature_names:
            # Check key with and without leading spaces
            val = event_features.get(feat, event_features.get(f" {feat}", None))
            if val is None or pd.isna(val) or np.isinf(val):
                val = self.imputation_values.get(feat, 0.0)
            row_dict[feat] = float(val)

        df_row = pd.DataFrame([row_dict], columns=self.feature_names)
        df_scaled = self.scaler.transform(df_row)
        return pd.DataFrame(df_scaled, columns=self.feature_names)

    def predict(self, event_features: Dict[str, Any]) -> Dict[str, Any]:
        """
        Performs real-time threat inference on a single network flow event.
        """
        X_scaled = self.preprocess_input(event_features)
        
        # Probabilities & Prediction
        probabilities = self.model.predict_proba(X_scaled)[0]
        predicted_idx = int(np.argmax(probabilities))
        predicted_class = self.class_names[predicted_idx]
        confidence = float(probabilities[predicted_idx])
        
        is_threat = bool(predicted_class != "BENIGN")

        # Class Probability Distribution
        class_probs = {
            cls_name: round(float(probabilities[i]), 4)
            for i, cls_name in enumerate(self.class_names)
        }

        # Feature Importance Attributions (Top 5 features)
        top_features = {}
        if hasattr(self.model, "feature_importances_"):
            importances = self.model.feature_importances_
            top_indices = np.argsort(importances)[-5:][::-1]
            for idx in top_indices:
                feat_name = self.feature_names[idx]
                top_features[feat_name] = round(float(importances[idx]), 4)

        return {
            "is_threat": is_threat,
            "attack_type": predicted_class,
            "confidence_score": round(confidence, 4),
            "model_used": type(self.model).__name__,
            "class_probabilities": class_probs,
            "top_contributing_features": top_features
        }

    def predict_batch(self, events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Run batch inference across multiple flow records."""
        return [self.predict(ev) for ev in events]

# Global singleton helper
_predictor_instance = None

def predict_threat(event_features: Dict[str, Any]) -> Dict[str, Any]:
    """Convenience function for external modules to call inference directly."""
    global _predictor_instance
    if _predictor_instance is None:
        _predictor_instance = ThreatPredictor()
    return _predictor_instance.predict(event_features)

if __name__ == "__main__":
    # Test demonstration with a sample synthetic event
    sample_flow = {
        "Destination Port": 80,
        "Flow Duration": 25000,
        "Total Fwd Packets": 60,
        "Total Backward Packets": 1,
        "Total Length of Fwd Packets": 2400,
        "Flow Bytes/s": 120000.0,
        "Flow Packets/s": 2440.0,
        "SYN Flag Count": 1
    }
    result = predict_threat(sample_flow)
    import json
    print("\nSample Inference Result:")
    print(json.dumps(result, indent=2))
