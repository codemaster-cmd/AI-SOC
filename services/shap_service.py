"""
Explainable AI (XAI) Service using SHAP
---------------------------------------
Generates mathematically rigorous feature contributions for the XGBoost
threat-detection pipeline using shap.TreeExplainer.

Guarantees:
- Uses actual SHAP output from the trained model (no fabricated feature importance).
- Identifies top contributing features and their numerical contribution values.
- Formulates concise, plain-language explanations suitable for SOC analysts.
- Enforces strict non-causality terminology (features contribute to the statistical
  model prediction, but do not imply direct real-world attack causation).
"""

import joblib
import os
import tempfile
# Ensure Matplotlib uses a writable directory to avoid font-scanning timeouts in sandbox
os.environ.setdefault("MPLCONFIGDIR", os.path.join(tempfile.gettempdir(), "ai_soc_mpl"))
from typing import Dict, Any, List, Optional, Tuple, Union
import numpy as np
import pandas as pd
from pydantic import BaseModel, Field
import shap

from src.common.logger import get_logger

logger = get_logger("SHAPExplainabilityService")

class FeatureContribution(BaseModel):
    """Detailed SHAP contribution for a single feature."""
    feature_name: str = Field(..., description="Name of the flow or security metric")
    contribution_value: float = Field(..., description="SHAP value for the predicted class (+ increases, - decreases)")
    observed_value: float = Field(..., description="Observed feature value in the security event")
    impact_direction: str = Field(..., description="'increases_prediction' or 'decreases_prediction'")
    relative_weight_pct: Optional[float] = Field(default=None, description="Percentage of total absolute SHAP magnitude")

class SHAPExplanationResponse(BaseModel):
    """Complete Explainable AI dossier for an incident or telemetry event."""
    prediction: str = Field(..., examples=["Malicious"], description="'Malicious' or 'Benign'")
    attack_category: str = Field(..., examples=["DoS"], description="Predicted threat category or BENIGN")
    target_class: str = Field(..., description="Target class evaluated for SHAP contributions")
    base_value: float = Field(..., description="Model base/expected value before feature effects")
    top_contributing_features: List[FeatureContribution] = Field(
        ...,
        description="Top features ranked by absolute SHAP contribution magnitude"
    )
    all_feature_contributions: Dict[str, float] = Field(
        default_factory=dict,
        description="Full mapping of feature names to their SHAP contribution values"
    )
    explanation: str = Field(
        ...,
        examples=["The prediction was primarily influenced by the observed values of the top contributing security features: Destination Port, Flow Duration, and Flow Packets/s."],
        description="Concise plain-language SOC analyst explanation"
    )
    disclaimer: str = Field(
        default="These features contributed to the statistical model prediction and do not indicate direct causation.",
        description="Mandatory scientific non-causality disclaimer"
    )
    model_version: str = Field(default="xgboost_v1.0")
    is_actual_shap_output: bool = Field(default=True, description="Confirms un-fabricated SHAP calculation")

class SHAPExplainerService:
    """
    Singleton service managing shap.TreeExplainer instances for the XGBoost model.
    """
    def __init__(
        self,
        model=None,
        feature_names: Optional[List[str]] = None,
        class_names: Optional[List[str]] = None,
        models_dir: str = "ml/models"
    ):
        self.models_dir = models_dir
        self.model = model
        self.feature_names = feature_names or []
        self.class_names = class_names or []
        self.explainer = None
        
        self._initialize()

    def _initialize(self):
        """Loads artifacts if not explicitly injected and constructs TreeExplainer."""
        try:
            if self.model is None:
                model_path = os.path.join(self.models_dir, "xgboost.pkl")
                if os.path.exists(model_path):
                    self.model = joblib.load(model_path)
                else:
                    logger.warning(f"Model file not found at {model_path}. TreeExplainer deferred.")
                    return

            if not self.feature_names:
                fn_path = os.path.join(self.models_dir, "feature_names.pkl")
                if os.path.exists(fn_path):
                    self.feature_names = joblib.load(fn_path)

            if not self.class_names:
                le_path = os.path.join(self.models_dir, "label_encoder.pkl")
                if os.path.exists(le_path):
                    le = joblib.load(le_path)
                    self.class_names = list(le.classes_)

            if self.model is not None:
                logger.info("Initializing shap.TreeExplainer on champion XGBoost model...")
                self.explainer = shap.TreeExplainer(self.model)
                logger.info(f"TreeExplainer successfully initialized for classes: {self.class_names}")
        except Exception as e:
            logger.error(f"Failed to initialize shap.TreeExplainer: {e}", exc_info=True)
            self.explainer = None

    def explain_sample(
        self,
        X_scaled: Union[pd.DataFrame, np.ndarray],
        raw_features: Dict[str, Any],
        prediction: str,
        attack_category: str,
        top_k: int = 5,
        model_version: str = "xgboost_v1.0"
    ) -> SHAPExplanationResponse:
        """
        Calculates exact SHAP values for a single scaled sample vector.
        
        Args:
            X_scaled: Scaled feature representation (1 x N).
            raw_features: Dictionary of unscaled observed feature values.
            prediction: 'Malicious' or 'Benign'.
            attack_category: e.g. 'DoS', 'PortScan', 'BruteForce', 'Botnet', 'BENIGN'.
            top_k: Number of top contributing features to highlight (default: 5).
            model_version: Serialized model version identifier.
        """
        if self.explainer is None:
            self._initialize()
            if self.explainer is None:
                raise RuntimeError("SHAP TreeExplainer could not be initialized.")

        # Ensure DataFrame or 2D array
        if isinstance(X_scaled, pd.DataFrame):
            df_scaled = X_scaled
        else:
            df_scaled = pd.DataFrame(X_scaled, columns=self.feature_names)

        # Compute raw SHAP values from TreeExplainer
        # For multiclass XGBoost, shap_values has shape (n_samples, n_features, n_classes) or is a list of arrays
        raw_shap_output = self.explainer.shap_values(df_scaled)

        # Resolve target class index
        target_class_idx = 0
        if prediction == "Malicious":
            # Match attack category if known, else pick first non-benign
            if attack_category in self.class_names:
                target_class_idx = self.class_names.index(attack_category)
            else:
                # Default to highest non-benign index if possible
                target_class_idx = 1 if len(self.class_names) > 1 else 0
        else:
            if "BENIGN" in self.class_names:
                target_class_idx = self.class_names.index("BENIGN")
            else:
                target_class_idx = 0

        target_class_name = (
            self.class_names[target_class_idx]
            if target_class_idx < len(self.class_names)
            else attack_category
        )

        # Extract 1D array of feature SHAP values for target class
        if isinstance(raw_shap_output, list):
            # List of (n_samples, n_features) arrays
            sample_shap = raw_shap_output[target_class_idx][0]
        elif isinstance(raw_shap_output, np.ndarray) and raw_shap_output.ndim == 3:
            # (n_samples, n_features, n_classes)
            sample_shap = raw_shap_output[0, :, target_class_idx]
        elif isinstance(raw_shap_output, np.ndarray) and raw_shap_output.ndim == 2:
            # (n_samples, n_features)
            sample_shap = raw_shap_output[0]
        else:
            raise ValueError(f"Unexpected shap_values output shape/type: {type(raw_shap_output)}")

        # Base / expected value
        expected_val = 0.0
        if hasattr(self.explainer, "expected_value"):
            ev = self.explainer.expected_value
            if isinstance(ev, (list, np.ndarray)) and len(ev) > target_class_idx:
                expected_val = float(ev[target_class_idx])
            elif isinstance(ev, (int, float)):
                expected_val = float(ev)

        # Rank features by absolute SHAP magnitude descending
        abs_shap = np.abs(sample_shap)
        total_abs_magnitude = float(np.sum(abs_shap)) if np.sum(abs_shap) > 0 else 1.0
        ranked_indices = np.argsort(abs_shap)[::-1]

        top_features: List[FeatureContribution] = []
        all_contributions: Dict[str, float] = {}

        for idx in range(len(self.feature_names)):
            feat_name = self.feature_names[idx]
            val = float(sample_shap[idx])
            all_contributions[feat_name] = round(val, 4)

        for rank_pos in range(min(top_k, len(self.feature_names))):
            idx = int(ranked_indices[rank_pos])
            feat_name = self.feature_names[idx]
            shap_val = float(sample_shap[idx])
            obs_val = float(raw_features.get(feat_name, 0.0))
            direction = "increases_prediction" if shap_val > 0 else "decreases_prediction"
            rel_pct = round((abs(shap_val) / total_abs_magnitude) * 100.0, 1)

            top_features.append(
                FeatureContribution(
                    feature_name=feat_name,
                    contribution_value=round(shap_val, 4),
                    observed_value=round(obs_val, 4),
                    impact_direction=direction,
                    relative_weight_pct=rel_pct
                )
            )

        # Construct concise plain-language SOC explanation
        # Example format:
        # "The prediction was primarily influenced by the observed values of the top contributing security features: Destination Port, Flow Duration, and Flow Packets/s."
        top_names = [f.feature_name for f in top_features[:3]]
        if len(top_names) == 1:
            names_str = top_names[0]
        elif len(top_names) == 2:
            names_str = f"{top_names[0]} and {top_names[1]}"
        elif len(top_names) >= 3:
            names_str = f"{top_names[0]}, {top_names[1]}, and {top_names[2]}"
        else:
            names_str = "observed network flow metrics"

        concise_explanation = (
            f"The prediction was primarily influenced by the observed values of the top contributing security features: {names_str}."
        )

        return SHAPExplanationResponse(
            prediction=prediction,
            attack_category=attack_category,
            target_class=target_class_name,
            base_value=round(expected_val, 4),
            top_contributing_features=top_features,
            all_feature_contributions=all_contributions,
            explanation=concise_explanation,
            model_version=model_version,
            is_actual_shap_output=True
        )

# Global singleton
_shap_service: Optional[SHAPExplainerService] = None

def get_shap_service(model=None, feature_names=None, class_names=None) -> SHAPExplainerService:
    """Returns the singleton instance of SHAPExplainerService."""
    global _shap_service
    if _shap_service is None or model is not None:
        _shap_service = SHAPExplainerService(
            model=model,
            feature_names=feature_names,
            class_names=class_names
        )
    return _shap_service
