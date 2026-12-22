"""
Threat Detection Engine Service
-------------------------------
A production-ready, reusable threat detection service that accepts a single
normalized security event and evaluates whether it is Malicious or Benign
using the trained XGBoost champion model.

Flow:
Security Event -> Feature Validation & Preparation -> Preprocessing Scaler ->
XGBoost Model -> Attack Probability -> Threshold -> Structured Prediction Output
"""

import os
import joblib
from datetime import datetime, timezone
import numpy as np
import pandas as pd
from typing import Dict, Any, List, Optional, Tuple
from services.shap_service import get_shap_service, SHAPExplainerService
from src.common.logger import get_logger

logger = get_logger("ThreatDetectionEngine")

class ThreatDetectionEngine:
    """
    Reusable Threat Detection Service wrapping the trained XGBoost model.
    """
    def __init__(
        self,
        models_dir: str = "ml/models",
        default_threshold: float = 0.50,
        model_version: str = "xgboost_v1.0"
    ):
        self.models_dir = models_dir
        self.threshold = default_threshold
        self.model_version = model_version
        
        self.model = None
        self.scaler = None
        self.label_encoder = None
        self.feature_names: List[str] = []
        self.imputation_values: Dict[str, float] = {}
        self.class_names: List[str] = []
        self.shap_service: Optional[SHAPExplainerService] = None
        
        self._load_pipeline()

    def _load_pipeline(self):
        """Loads all serialized model and preprocessing artifacts from disk."""
        model_path = os.path.join(self.models_dir, "xgboost.pkl")
        scaler_path = os.path.join(self.models_dir, "scaler.pkl")
        le_path = os.path.join(self.models_dir, "label_encoder.pkl")
        fn_path = os.path.join(self.models_dir, "feature_names.pkl")
        imp_path = os.path.join(self.models_dir, "imputation_values.pkl")

        for path in [model_path, scaler_path, le_path, fn_path]:
            if not os.path.exists(path):
                raise FileNotFoundError(f"Required artifact not found: '{path}'. Please run training first.")

        self.model = joblib.load(model_path)
        self.scaler = joblib.load(scaler_path)
        self.label_encoder = joblib.load(le_path)
        self.feature_names = joblib.load(fn_path)

        if os.path.exists(imp_path):
            self.imputation_values = joblib.load(imp_path)

        self.class_names = list(self.label_encoder.classes_)
        
        # Initialize Explainable AI service with SHAP TreeExplainer
        try:
            self.shap_service = get_shap_service(
                model=self.model,
                feature_names=self.feature_names,
                class_names=self.class_names
            )
        except Exception as e:
            logger.warning(f"Could not initialize SHAP service: {e}")
            self.shap_service = None

        logger.info(f"Initialized ThreatDetectionEngine ({self.model_version}) with {len(self.feature_names)} features.")
        logger.info(f"Target classes: {self.class_names}")

    def prepare_features(
        self,
        security_event: Dict[str, Any],
        strict: bool = True
    ) -> Tuple[pd.DataFrame, Dict[str, float]]:
        """
        Validates and prepares input features against supported model specifications.
        
        Raises:
            TypeError: If security_event is not a dict or a feature value is not numeric.
            ValueError: If strict=True and any required model feature is missing.
        """
        if not isinstance(security_event, dict):
            raise TypeError(f"Input security event must be a dictionary, got {type(security_event).__name__}")

        # Check for missing features
        missing_features = [f for f in self.feature_names if f not in security_event]
        if missing_features:
            if strict:
                raise ValueError(
                    f"Security event is missing {len(missing_features)} required feature(s): {missing_features[:5]}..."
                )
            else:
                logger.warning(f"Missing {len(missing_features)} features. Imputing with baseline medians.")

        cleaned_features: Dict[str, float] = {}

        # Validate types and extract supported features
        for feat in self.feature_names:
            if feat in security_event:
                val = security_event[feat]
                # Reject booleans (isinstance(True, int) is True in Python)
                if isinstance(val, bool):
                    raise TypeError(f"Invalid type for feature '{feat}': boolean value '{val}' is not allowed.")
                try:
                    num_val = float(val)
                    if np.isnan(num_val) or np.isinf(num_val):
                        num_val = self.imputation_values.get(feat, 0.0)
                    cleaned_features[feat] = num_val
                except (ValueError, TypeError):
                    raise TypeError(
                        f"Invalid type for feature '{feat}': could not convert {repr(val)} ({type(val).__name__}) to float."
                    )
            else:
                # Impute missing feature
                cleaned_features[feat] = float(self.imputation_values.get(feat, 0.0))

        # Scale features using pre-fitted scaler
        df_row = pd.DataFrame([cleaned_features], columns=self.feature_names)
        scaled_array = self.scaler.transform(df_row)
        df_scaled = pd.DataFrame(scaled_array, columns=self.feature_names)

        return df_scaled, cleaned_features

    def detect_threat(
        self,
        security_event: Dict[str, Any],
        threshold: Optional[float] = None,
        strict: bool = True
    ) -> Dict[str, Any]:
        """
        Main threat detection pipeline:
        Security Event -> Feature Preparation -> Scaler -> Model -> Attack Probability -> Threshold -> Prediction
        """
        active_threshold = threshold if threshold is not None else self.threshold

        # Step 1: Feature Preparation & Validation
        X_scaled, relevant_features = self.prepare_features(security_event, strict=strict)

        # Step 2: Model Inference
        # Get raw probability distribution across all classes
        probabilities = self.model.predict_proba(X_scaled)[0]
        predicted_idx = int(np.argmax(probabilities))
        predicted_class = self.class_names[predicted_idx]

        # Calculate Attack Probability
        # Benign is index 0. Attack probability = 1.0 - P(BENIGN)
        benign_idx = self.class_names.index("BENIGN") if "BENIGN" in self.class_names else 0
        p_benign = float(probabilities[benign_idx])
        attack_probability = float(1.0 - p_benign)

        # Step 3: Threshold Application
        if attack_probability >= active_threshold:
            prediction = "Malicious"
            # If the top class is an attack, use it; otherwise pick the highest attack class
            if predicted_class != "BENIGN":
                attack_category = predicted_class
            else:
                # Top attack class excluding BENIGN
                attack_probs = [(self.class_names[i], float(probabilities[i])) for i in range(len(self.class_names)) if i != benign_idx]
                attack_category = max(attack_probs, key=lambda x: x[1])[0]
        else:
            prediction = "Benign"
            attack_category = "BENIGN"

        # Step 4: Explainable AI using actual SHAP TreeExplainer
        top_contributions: Dict[str, float] = {}
        shap_explanation: Optional[Dict[str, Any]] = None
        explanation_summary: str = ""

        try:
            if self.shap_service:
                shap_res = self.shap_service.explain_sample(
                    X_scaled=X_scaled,
                    raw_features=relevant_features,
                    prediction=prediction,
                    attack_category=attack_category,
                    top_k=5,
                    model_version=self.model_version
                )
                shap_explanation = shap_res.model_dump()
                explanation_summary = shap_res.explanation
                # Populate top_contributing_features with actual SHAP contribution values
                for fc in shap_res.top_contributing_features:
                    top_contributions[fc.feature_name] = fc.contribution_value
            elif hasattr(self.model, "feature_importances_"):
                importances = self.model.feature_importances_
                top_indices = np.argsort(importances)[-5:][::-1]
                for idx in top_indices:
                    feat_name = self.feature_names[idx]
                    top_contributions[feat_name] = round(float(importances[idx]), 4)
        except Exception as e:
            logger.warning(f"Error computing SHAP values: {e}")
            if hasattr(self.model, "feature_importances_"):
                importances = self.model.feature_importances_
                top_indices = np.argsort(importances)[-5:][::-1]
                for idx in top_indices:
                    feat_name = self.feature_names[idx]
                    top_contributions[feat_name] = round(float(importances[idx]), 4)

        # Detailed class probabilities mapping
        class_probs = {
            cls_name: round(float(probabilities[i]), 4)
            for i, cls_name in enumerate(self.class_names)
        }

        # Step 5: Construct Structured Output
        timestamp_str = datetime.now(timezone.utc).isoformat()

        output = {
            "prediction": prediction,
            "attack_category": attack_category,
            "attack_probability": round(attack_probability, 4),
            "threshold_applied": active_threshold,
            "model_version": self.model_version,
            "timestamp": timestamp_str,
            "class_probabilities": class_probs,
            "top_contributing_features": top_contributions,
            "shap_explanation": shap_explanation,
            "explanation_summary": explanation_summary,
            "features": relevant_features
        }

        return output

    def explain_threat(
        self,
        security_event: Dict[str, Any],
        threshold: Optional[float] = None
    ) -> Dict[str, Any]:
        """
        Executes threat detection and returns the full Explainable AI (SHAP) dossier.
        """
        detection = self.detect_threat(security_event, threshold=threshold, strict=False)
        return detection.get("shap_explanation") or {}

