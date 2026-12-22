"""
Module 6: Response Strategy Generation Service
-----------------------------------------------
Generates candidate mitigation strategies for confirmed security incidents
based on attack category and affected asset type.

SAFETY GUARANTEE & DISCLAIMER:
- This platform operates strictly in SIMULATED-ONLY mode.
- It will NEVER execute real system commands, drop real network packets,
  or disable real user accounts.
- Mitigation metrics (mitigation_strength, containment_capability,
  estimated_attack_stopping_probability) are configurable prototype parameters,
  NOT measured ML predictions.
"""

import json
import os
from typing import Dict, Any, List, Optional, Union
from pydantic import BaseModel, Field
from src.common.logger import get_logger

logger = get_logger("ResponseStrategyService")

DEFAULT_STRATEGIES_PATH = os.path.join("config", "response_strategies.json")

# Attack alias resolution to match strategy playbooks
ATTACK_TYPE_ALIASES = {
    "DOS": "DoS",
    "DDOS": "DoS",
    "DENIAL OF SERVICE": "DoS",
    "PORTSCAN": "PortScan",
    "PORT SCAN": "PortScan",
    "PORT_SCAN": "PortScan",
    "BRUTEFORCE": "BruteForce",
    "BRUTE FORCE": "BruteForce",
    "BRUTE_FORCE": "BruteForce",
    "PASSWORD GUESSING": "BruteForce",
    "PASSWORD_GUESSING": "BruteForce",
    "BOT": "Botnet",
    "BOTNET": "Botnet",
    "WEBATTACK": "WebAttack",
    "WEB ATTACK": "WebAttack",
    "WEB_ATTACK": "WebAttack",
    "PHISHING": "Phishing",
    "PRIVILEGE ESCALATION": "Privilege Escalation",
    "PRIVILEGE_ESCALATION": "Privilege Escalation",
    "LATERAL MOVEMENT": "Lateral Movement",
    "LATERAL_MOVEMENT": "Lateral Movement",
    "RANSOMWARE": "Ransomware",
    "RANSOMWARE ENCRYPTION": "Ransomware"
}

class ResponseStrategy(BaseModel):
    """Candidate mitigation response strategy model."""
    strategy_id: str = Field(..., description="Unique strategy identifier (e.g. STRAT-BLOCK-IP)")
    name: str = Field(..., description="Human-readable strategy name")
    action_type: str = Field(..., description="Action primitive: BLOCK_IP, RATE_LIMIT, ISOLATE_HOST, DISABLE_ACCOUNT, MONITOR_ONLY")
    description: str = Field(..., description="Technical mitigation overview")
    applicable_attack_types: List[str] = Field(default_factory=list)
    applicable_asset_types: List[str] = Field(default_factory=list)
    mitigation_strength: float = Field(..., ge=0.0, le=100.0, description="Configurable mitigation power score (0-100)")
    containment_capability: float = Field(..., ge=0.0, le=100.0, description="Estimated blast radius containment ability (0-100)")
    estimated_attack_stopping_probability: float = Field(..., ge=0.0, le=1.0, description="Configurable heuristic stopping probability (0.0-1.0)")
    simulated_command: str = Field(..., description="Simulated syntax preview (never executed)")
    target_entity: str = Field(default="network_flow", description="Target object: source_ip, destination_ip, destination_port, user_account")
    operational_overhead: str = Field(default="LOW", description="LOW, MEDIUM, HIGH")
    disruption_risk: str = Field(default="LOW", description="NONE, LOW, MEDIUM, CRITICAL")
    execution_mode: str = Field(default="SIMULATED_ONLY", description="Guarantees zero execution on real infrastructure")
    is_real_action: bool = Field(default=False, description="Always False; safe simulation only")
    disclaimer: str = Field(
        default="PROTOTYPE CONFIGURATION VALUE: This mitigation metric is an educational prototype parameter and is not a measured ML result or real security command."
    )

class StrategyGenerationResult(BaseModel):
    """Container for candidate response strategies returned for an incident."""
    incident_id: str
    attack_type: str
    affected_asset_type: str
    candidate_count: int
    strategies: List[ResponseStrategy]
    execution_mode: str = "SIMULATED_ONLY"
    disclaimer: str = "Responses are simulated candidates for analyst decision support. Zero real system commands executed."

class ResponseStrategyGenerator:
    """
    Service layer for generating context-sensitive candidate response strategies.
    Filters the strategy library by attack category and target asset type.
    """

    def __init__(self, strategies_file: str = DEFAULT_STRATEGIES_PATH):
        self.strategies_file = strategies_file
        self.strategies: List[Dict[str, Any]] = self._load_strategies()

    def _load_strategies(self) -> List[Dict[str, Any]]:
        """Loads and parses the response strategy catalog from disk."""
        if not os.path.exists(self.strategies_file):
            logger.warning(f"Response strategies file not found at '{self.strategies_file}'. Using fallback catalog.")
            return []

        try:
            with open(self.strategies_file, "r", encoding="utf-8") as f:
                data = json.load(f)
            strategies = data.get("strategies", [])
            logger.info(f"Loaded {len(strategies)} response strategies from '{self.strategies_file}'.")
            return strategies
        except Exception as e:
            logger.error(f"Failed to load response strategies from '{self.strategies_file}': {e}")
            return []

    def normalize_attack_type(self, attack_type: Optional[str]) -> str:
        """Resolves synonyms and casing to canonical attack category."""
        if not attack_type:
            return "Unknown"
        upper = attack_type.strip().upper()
        return ATTACK_TYPE_ALIASES.get(upper, attack_type.strip())

    def get_all_strategies(self) -> List[ResponseStrategy]:
        """Returns all configured strategies in the library."""
        return [ResponseStrategy(**s) for s in self.strategies]

    def get_strategy_by_id(self, strategy_id: str) -> Optional[ResponseStrategy]:
        """Retrieves a specific strategy by its strategy_id."""
        for s in self.strategies:
            if s.get("strategy_id") == strategy_id:
                return ResponseStrategy(**s)
        return None

    def generate_candidate_strategies(
        self,
        incident: Dict[str, Any],
        asset: Optional[Union[Dict[str, Any], Any]] = None
    ) -> List[ResponseStrategy]:
        """
        Generates multiple candidate response strategies conditioned on the incident
        attack category and affected asset type.

        Args:
            incident: Dictionary containing incident details (prediction, attack_type, source_ip, destination_ip, etc.)
            asset: Optional asset dictionary or AssetMetadata instance.

        Returns:
            List of multiple ResponseStrategy candidates (minimum 2 candidates for malicious incidents).
        """
        prediction = incident.get("prediction", "Malicious")
        raw_attack = incident.get("attack_type") or incident.get("attack_category") or "Unknown"
        canonical_attack = self.normalize_attack_type(raw_attack)

        # For Benign traffic, return strictly passive MONITOR_ONLY
        if prediction != "Malicious" or canonical_attack.upper() == "BENIGN":
            monitor_strat = self.get_strategy_by_id("STRAT-MONITOR-ONLY")
            if monitor_strat:
                return [monitor_strat]
            return []

        # Extract asset type
        asset_type = "Server"
        if asset is not None:
            if hasattr(asset, "asset_type"):
                asset_type = asset.asset_type
            elif isinstance(asset, dict):
                asset_type = asset.get("asset_type", "Server")

        # Telemetry parameters for simulated command interpolation
        source_ip = incident.get("source_ip", "10.0.0.1")
        destination_ip = incident.get("destination_ip", "192.168.1.1")
        destination_port = str(incident.get("destination_port", 80))
        event_id = str(incident.get("incident_id") or incident.get("event_id") or "EVT-UNKNOWN")
        user_id = incident.get("user_id", "compromised_user_account")

        candidates: List[ResponseStrategy] = []

        for item in self.strategies:
            app_attacks = [a.upper() for a in item.get("applicable_attack_types", [])]
            app_assets = [a.upper() for a in item.get("applicable_asset_types", [])]

            # Check attack match ("*" matches all attacks)
            attack_match = ("*" in app_attacks) or (canonical_attack.upper() in app_attacks)

            # Check asset match ("*" matches all assets)
            asset_match = ("*" in app_assets) or (asset_type.upper() in app_assets)

            if attack_match and asset_match:
                # Interpolate parameters safely into simulated command preview
                cmd_template = item.get("simulated_command", "")
                interpolated_cmd = cmd_template.format(
                    source_ip=source_ip,
                    destination_ip=destination_ip,
                    destination_port=destination_port,
                    event_id=event_id,
                    target_user_id=user_id
                )

                strat_dict = item.copy()
                strat_dict["simulated_command"] = interpolated_cmd
                candidates.append(ResponseStrategy(**strat_dict))

        # Guarantee multiple candidates (minimum 2): if filters yielded < 2, add passive MONITOR_ONLY
        if len(candidates) < 2:
            monitor_strat = self.get_strategy_by_id("STRAT-MONITOR-ONLY")
            if monitor_strat and not any(c.strategy_id == "STRAT-MONITOR-ONLY" for c in candidates):
                candidates.append(monitor_strat)

        logger.info(
            f"Generated {len(candidates)} candidate response strategies for incident "
            f"'{event_id}' (Attack: {canonical_attack}, Asset Type: {asset_type})."
        )
        return candidates

# Global singleton instance
_strategy_generator_instance: Optional[ResponseStrategyGenerator] = None

def get_strategy_generator(strategies_file: str = DEFAULT_STRATEGIES_PATH) -> ResponseStrategyGenerator:
    """Returns a singleton instance of ResponseStrategyGenerator."""
    global _strategy_generator_instance
    if _strategy_generator_instance is None:
        _strategy_generator_instance = ResponseStrategyGenerator(strategies_file=strategies_file)
    return _strategy_generator_instance
