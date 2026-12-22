"""
Security Log Analysis Router
----------------------------
Primary ingestion & real-time log analysis endpoint.
Normalizes incoming security telemetry, evaluates via the ML Threat Detection Engine,
logs events safely (with IP masking), and returns structured alert records.
"""

from fastapi import APIRouter, HTTPException, status
import uuid
from backend.schemas.api_schemas import LogAnalysisRequest, LogAnalysisResponse
from backend.routers.health import get_engine
from backend.database.incident_service import IncidentService, calculate_initial_severity
from src.module4_mitre.mitre_analyzer import get_mitre_analyzer
from services.business_impact import get_bia_analyzer
from services.response_strategy import get_strategy_generator
from services.simulation_engine import get_simulation_engine
from services.risk_scoring import get_risk_engine
from services.governance import ApprovalPolicy
from src.common.logger import get_logger

logger = get_logger("LogAnalysisAPI")

router = APIRouter(prefix="/api/v1/logs", tags=["Log Analysis"])

def mask_ip(ip_str: str) -> str:
    """Masks internal octets of an IP address for privacy-compliant security logging."""
    parts = ip_str.split(".")
    if len(parts) == 4:
        return f"{parts[0]}.{parts[1]}.***.{parts[3]}"
    return ip_str

@router.post(
    "/analyze",
    response_model=LogAnalysisResponse,
    status_code=status.HTTP_200_OK,
    summary="Analyze Security Event Telemetry",
    description="Receives a security telemetry event, normalizes features, executes threat detection, enriches with MITRE ATT&CK context, persists incident to MongoDB, and produces actionable security insights."
)
async def analyze_security_log(request: LogAnalysisRequest):
    if not request.features:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="The 'features' dictionary cannot be empty."
        )

    # Step 1: Input Normalization & Feature Alignment
    raw_features = request.features
    normalized_features = {}
    
    # Strip whitespace from keys
    for k, v in raw_features.items():
        normalized_features[str(k).strip()] = v

    # Reconcile Destination Port from request metadata if missing in features
    if "Destination Port" not in normalized_features:
        normalized_features["Destination Port"] = float(request.destination_port)

    # Exclude non-generalizing identity columns to ensure data hygiene
    for identity_col in ["Flow ID", "Source IP", "Destination IP", "Timestamp", "Src IP", "Dst IP"]:
        normalized_features.pop(identity_col, None)

    # Step 2: ML Threat Detection (Module 3)
    event_id = request.event_id or str(uuid.uuid4())
    engine = get_engine()
    try:
        detection = engine.detect_threat(
            security_event=normalized_features,
            threshold=request.threshold,
            strict=False  # Allows median imputation for unprovided secondary metrics
        )
    except (TypeError, ValueError) as e:
        logger.warning(f"Error validating flow features for event {event_id}: {e}")
        raise HTTPException(
            status_code=422,
            detail=f"Invalid telemetry feature data: {str(e)}"
        )
    except Exception as e:
        logger.error(f"Unexpected error processing event {event_id}: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Internal analysis pipeline error."
        )

    model_version = detection.get("model_version", "xgboost_v1.0")

    # Audit: Prediction Generated
    IncidentService.log_audit(
        action="PREDICTION_GENERATED",
        event_type="PREDICTION_GENERATED",
        actor="threat_detection_engine",
        incident_id=event_id,
        model_version=model_version,
        decision_info={
            "incident_id": event_id,
            "prediction": detection["prediction"],
            "attack_category": detection["attack_category"],
            "attack_probability": detection["attack_probability"],
            "threshold": request.threshold,
            "model_version": model_version
        }
    )

    # Step 3: MITRE ATT&CK Context Enrichment (Module 4)
    # Note: ML model classifies the threat category; MITRE context is applied deterministically.
    mitre_analyzer = get_mitre_analyzer()
    mitre_info = mitre_analyzer.enrich_threat(
        attack_type=detection["attack_category"],
        prediction=detection["prediction"]
    )

    # Step 4: Business Impact Analysis (Module 5)
    # Evaluates operational disruption on affected enterprise asset
    bia_analyzer = get_bia_analyzer()
    target_asset = bia_analyzer.get_asset_by_ip(request.destination_ip)
    if target_asset is None:
        target_asset = bia_analyzer.get_fallback_asset(request.destination_ip)
    
    bia_result = bia_analyzer.calculate_impact(asset=target_asset)
    bia_dict = bia_result.model_dump()

    # Step 5: Response Strategy Generation (Module 6)
    # Generates candidate mitigation strategies conditioned on attack type & asset type
    strategy_gen = get_strategy_generator()
    candidate_strats = strategy_gen.generate_candidate_strategies(
        incident={
            "incident_id": event_id,
            "prediction": detection["prediction"],
            "attack_type": detection["attack_category"],
            "source_ip": request.source_ip,
            "destination_ip": request.destination_ip,
            "destination_port": request.destination_port
        },
        asset=target_asset
    )
    candidate_responses_list = [s.model_dump() for s in candidate_strats]

    # Audit: Response Candidates Generated
    IncidentService.log_audit(
        action="RESPONSE_CANDIDATES_GENERATED",
        event_type="RESPONSE_CANDIDATES_GENERATED",
        actor="response_strategy_generator",
        incident_id=event_id,
        model_version=model_version,
        decision_info={
            "incident_id": event_id,
            "candidate_count": len(candidate_strats),
            "strategy_ids": [s.strategy_id for s in candidate_strats],
            "attack_type": detection["attack_category"],
            "asset_type": target_asset.asset_type,
            "model_version": model_version
        }
    )

    # Step 5b: AI Response Simulation & Intelligent Decision Engine (Modules 7 & 8)
    sim_engine = get_simulation_engine()
    sim_dossier = sim_engine.simulate_and_rank(
        incident={
            "incident_id": event_id,
            "prediction": detection["prediction"],
            "attack_type": detection["attack_category"],
            "source_ip": request.source_ip,
            "destination_ip": request.destination_ip,
            "destination_port": request.destination_port
        },
        asset=target_asset,
        candidate_strategies=candidate_strats
    )
    is_malicious = (detection["prediction"] == "Malicious")
    simulation_results = [c.model_dump() for c in sim_dossier.candidate_comparison_table] if is_malicious else None
    recommended_response = (
        sim_dossier.candidate_comparison_table[0].model_dump()
        if sim_dossier.candidate_comparison_table and is_malicious
        else None
    )
    decision_score = (
        sim_dossier.candidate_comparison_table[0].decision_score
        if sim_dossier.candidate_comparison_table and is_malicious
        else None
    )

    # Audit: Simulation Completed
    IncidentService.log_audit(
        action="SIMULATION_COMPLETED",
        event_type="SIMULATION_COMPLETED",
        actor="ai_simulation_engine",
        incident_id=event_id,
        model_version=model_version,
        decision_info={
            "incident_id": event_id,
            "candidates_evaluated": len(sim_dossier.candidate_comparison_table),
            "top_candidates": [
                {
                    "strategy_id": c.strategy_id,
                    "security_effectiveness": c.security_effectiveness,
                    "business_impact": c.business_impact,
                    "decision_score": c.decision_score,
                    "rank": c.rank
                }
                for c in sim_dossier.candidate_comparison_table[:5]
            ],
            "model_version": model_version
        }
    )

    # Audit: Recommendation Generated
    IncidentService.log_audit(
        action="RECOMMENDATION_GENERATED",
        event_type="RECOMMENDATION_GENERATED",
        actor="ai_simulation_engine",
        incident_id=event_id,
        model_version=model_version,
        decision_info={
            "incident_id": event_id,
            "is_malicious": is_malicious,
            "recommended_strategy_id": sim_dossier.recommended_strategy_id if is_malicious else "STRAT-MONITOR-ONLY",
            "recommended_strategy_name": (recommended_response or {}).get("strategy_name", "Passive Monitoring"),
            "decision_score": decision_score,
            "model_version": model_version
        }
    )

    # Step 6: Derive Contextual Severity & Intelligent Risk Score
    severity = calculate_initial_severity(
        prediction=detection["prediction"],
        attack_type=detection["attack_category"],
        probability=detection["attack_probability"]
    )

    # Step 6b: Intelligent Risk Score Evaluation (Risk = (T + A + B + E) / 4)
    risk_engine = get_risk_engine()
    risk_assessment = risk_engine.calculate_risk(
        technical_severity=severity,
        asset_criticality=target_asset.asset_criticality,
        business_value=target_asset.service_importance,
        exploit_probability=detection["attack_probability"],
        incident_id=event_id,
        asset_name=target_asset.asset_name
    )
    risk_score = risk_assessment.risk_score
    priority_tier = risk_assessment.priority_tier

    # Step 6c: Human-in-the-Loop Governance Policy Gate
    # Critical & High -> Mandatory analyst approval required before response execution
    # Medium -> Optional review
    # Low & Informational -> Automatic simulated execution
    initial_approval_status, initial_execution_status, is_executed = ApprovalPolicy.get_initial_states(severity)

    # Step 7: Persist Incident to MongoDB
    incident_doc = {
        "incident_id": event_id,
        "timestamp": detection["timestamp"],
        "source_ip": request.source_ip,
        "destination_ip": request.destination_ip,
        "source_port": request.source_port,
        "destination_port": request.destination_port,
        "protocol": request.protocol or "TCP",
        "prediction": detection["prediction"],
        "attack_probability": detection["attack_probability"],
        "attack_type": detection["attack_category"],
        "severity": severity,
        "model_version": detection["model_version"],
        "top_contributing_features": detection["top_contributing_features"],
        "shap_explanation": detection.get("shap_explanation"),
        "explanation_summary": detection.get("explanation_summary"),
        "mitre_info": mitre_info,
        "business_impact": bia_dict,
        "candidate_responses": candidate_responses_list,
        "recommended_response": recommended_response,
        "decision_score": decision_score,
        "risk_score": risk_score,
        "priority_tier": priority_tier,
        "approval_status": initial_approval_status,
        "execution_status": initial_execution_status,
        "is_executed": is_executed,
        "modified_response": None,
        "analyst_decision": None
    }

    persisted_id = IncidentService.insert_incident(incident_doc)
    is_persisted = persisted_id is not None

    # Step 7b: Automatic simulated execution audit for low/informational severity
    if is_executed:
        IncidentService.log_audit(
            action="SIMULATED_RESPONSE_COMPLETED",
            event_type="SIMULATED_RESPONSE_COMPLETED",
            actor="system_auto_policy",
            incident_id=event_id,
            model_version=model_version,
            decision_info={
                "incident_id": event_id,
                "severity": severity,
                "priority_tier": priority_tier,
                "trigger": "AUTOMATIC_LOW_SEVERITY_POLICY",
                "reason": f"Automatic simulated execution policy applied for {severity} event.",
                "strategy": recommended_response,
                "model_version": model_version,
                "execution_mode": "SIMULATED_ONLY",
                "is_real_action": False
            }
        )

    # Step 8: Safe Logging (Privacy-Preserving)
    masked_src = mask_ip(request.source_ip)
    masked_dst = mask_ip(request.destination_ip)
    mitre_log_str = f" [MITRE: {mitre_info['technique_id']} {mitre_info['technique_name']}]" if mitre_info else ""
    rec_log_str = (
        f" | Rec: {sim_dossier.recommended_strategy_id} (DS: {decision_score})"
        if is_malicious and recommended_response
        else ""
    )
    logger.info(
        f"[LOG ANALYSIS] Event: {event_id} | "
        f"Flow: {masked_src} -> {masked_dst}:{request.destination_port} ({request.protocol}) | "
        f"Result: {detection['prediction']} [{detection['attack_category']}]{mitre_log_str} | "
        f"Risk: {priority_tier} ({risk_score:.1f}/100) | "
        f"BIA: {bia_result.impact_level} ({bia_result.business_impact_score:.1f}/100) | "
        f"Candidates: {len(candidate_strats)}{rec_log_str} | "
        f"(Prob: {detection['attack_probability']:.4f}, Severity: {severity}, Status: {initial_approval_status}, Persisted: {is_persisted})"
    )

    # Step 9: Construct Response
    if is_malicious:
        technique_str = f" ({mitre_info['technique_id']} - {mitre_info['technique_name']})" if mitre_info else ""
        approval_gate_str = (
            " [MANDATORY APPROVAL REQUIRED]"
            if ApprovalPolicy.requires_approval(severity)
            else " [AUTOMATIC EXECUTION]" if is_executed else " [OPTIONAL REVIEW]"
        )
        summary = (
            f"ALERT: Potential {detection['attack_category']} attack detected with "
            f"{detection['attack_probability']*100:.2f}% confidence targeting port {request.destination_port}"
            f"{technique_str} [Severity: {severity}, Risk: {priority_tier} ({risk_score:.1f}/100), "
            f"Business Impact: {bia_result.impact_level} ({bia_result.business_impact_score:.1f}/100)]{approval_gate_str}."
        )
    else:
        summary = (
            f"BENIGN: Normal network traffic verified with "
            f"{(1.0 - detection['attack_probability'])*100:.2f}% baseline confidence."
        )

    return LogAnalysisResponse(
        event_id=event_id,
        timestamp=detection["timestamp"],
        source_ip=request.source_ip,
        destination_ip=request.destination_ip,
        destination_port=request.destination_port,
        protocol=request.protocol or "TCP",
        prediction=detection["prediction"],
        attack_category=detection["attack_category"],
        attack_probability=detection["attack_probability"],
        confidence_score=detection["attack_probability"] if is_malicious else round(1.0 - detection["attack_probability"], 4),
        severity=severity,
        approval_status=initial_approval_status,
        execution_status=initial_execution_status,
        is_executed=is_executed,
        persisted=is_persisted,
        model_version=detection["model_version"],
        mitre_context=mitre_info,
        business_impact=bia_dict,
        candidate_responses=candidate_responses_list,
        simulation_results=simulation_results,
        recommended_response=recommended_response,
        decision_score=decision_score,
        risk_score=risk_score,
        priority_tier=priority_tier,
        risk_assessment=risk_assessment.model_dump(),
        top_contributing_features=detection["top_contributing_features"],
        shap_explanation=detection.get("shap_explanation"),
        explanation_summary=detection.get("explanation_summary"),
        analysis_summary=summary
    )
