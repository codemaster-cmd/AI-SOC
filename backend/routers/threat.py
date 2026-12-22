"""
Threat Prediction Router
------------------------
Exposes direct prediction endpoints using the trained XGBoost model.
"""

from fastapi import APIRouter, HTTPException, status
from backend.schemas.api_schemas import ThreatPredictRequest, ThreatPredictResponse
from backend.routers.health import get_engine
from src.common.logger import get_logger

logger = get_logger("ThreatAPI")

router = APIRouter(prefix="/api/v1/threat", tags=["Threat Detection"])

@router.post(
    "/predict",
    response_model=ThreatPredictResponse,
    status_code=status.HTTP_200_OK,
    summary="Predict Threat on Network Flow",
    description="Accepts flow telemetry features and returns threat classification, empirical attack probability, and feature importances."
)
async def predict_threat(request: ThreatPredictRequest):
    if not request.features:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Features payload cannot be empty."
        )

    engine = get_engine()
    try:
        result = engine.detect_threat(
            security_event=request.features,
            threshold=request.threshold,
            strict=request.strict
        )
        
        # Log safely without dumping sensitive customer payloads
        logger.info(
            f"[THREAT PREDICTION] Prediction: {result['prediction']} ({result['attack_category']}) "
            f"| Attack Prob: {result['attack_probability']:.4f} (Threshold: {result['threshold_applied']})"
        )
        return ThreatPredictResponse(**result)

    except (TypeError, ValueError) as e:
        logger.warning(f"Validation error in threat prediction: {e}")
        raise HTTPException(
            status_code=422,
            detail=f"Input validation error: {str(e)}"
        )
    except Exception as e:
        logger.error(f"Internal error during threat prediction: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="An internal error occurred while processing the threat prediction."
        )

@router.post(
    "/explain",
    status_code=status.HTTP_200_OK,
    summary="Generate SHAP Feature Contributions & Explanation",
    description="Calculates exact SHAP values for the security event and formulates a concise explanation suitable for an SOC analyst."
)
async def explain_threat_event(request: ThreatPredictRequest):
    if not request.features:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Features payload cannot be empty."
        )

    engine = get_engine()
    try:
        explanation = engine.explain_threat(
            security_event=request.features,
            threshold=request.threshold
        )
        if not explanation:
            # Fallback detection
            det = engine.detect_threat(request.features, threshold=request.threshold, strict=False)
            explanation = det.get("shap_explanation") or {
                "prediction": det["prediction"],
                "attack_category": det["attack_category"],
                "top_contributing_features": [
                    {"feature_name": k, "contribution_value": v, "observed_value": float(request.features.get(k, 0.0)), "impact_direction": "increases_prediction"}
                    for k, v in list(det.get("top_contributing_features", {}).items())[:5]
                ],
                "explanation": f"The prediction was primarily influenced by the observed values of the top contributing security features.",
                "disclaimer": "These features contributed to the statistical model prediction and do not indicate direct causation."
            }
        return explanation
    except Exception as e:
        logger.error(f"Error generating SHAP explanation: {e}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to generate SHAP explanation: {str(e)}"
        )

