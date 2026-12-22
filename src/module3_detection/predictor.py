"""
Threat Predictor Wrapper (Module 3)
-----------------------------------
Delegates inference to the unified ThreatDetectionEngine service.
Ensures backward compatibility with DetectionResult Pydantic schema.
"""

from typing import Dict, Any
from src.common.schemas import DetectionResult
from src.module3_detection.threat_detection_engine import ThreatDetectionEngine

class ThreatPredictor:
    def __init__(self, models_dir: str = "ml/models", threshold: float = 0.50):
        self.engine = ThreatDetectionEngine(models_dir=models_dir, default_threshold=threshold)
        self.feature_names = self.engine.feature_names
        self.class_names = self.engine.class_names

    def predict(self, raw_features: Dict[str, Any]) -> DetectionResult:
        res = self.engine.detect_threat(raw_features, strict=False)
        return DetectionResult(
            is_threat=(res["prediction"] == "Malicious"),
            attack_type=res["attack_category"],
            confidence_score=res["attack_probability"] if res["prediction"] == "Malicious" else res["class_probabilities"]["BENIGN"],
            model_name=res["model_version"],
            feature_contributions=res["top_contributing_features"]
        )
