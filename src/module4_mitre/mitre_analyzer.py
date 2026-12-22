"""
Module 4: MITRE ATT&CK Context Analysis Engine
-----------------------------------------------
Enriches confirmed malicious alerts with standardized MITRE ATT&CK Tactics,
Techniques, and contextual threat intelligence.

Architectural Note:
- The ML model (Module 3) detects attack categories (e.g. DoS, PortScan, Botnet).
- This module enriches detections with MITRE context using a deterministic mapping layer.
- MITRE context is NOT inferred directly by the ML classifier.
"""

import json
import os
from typing import Dict, Any, Optional
from src.common.logger import get_logger

logger = get_logger("MitreAnalyzer")

DEFAULT_MAPPING_PATH = os.path.join("config", "mitre_mapping.json")

# Synonyms and common aliases mapped to canonical keys in mitre_mapping.json
ATTACK_ALIASES = {
    "DOS": "DoS",
    "DENIAL OF SERVICE": "DoS",
    "DDoS": "DoS",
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
    "RANSOMWARE ENCRYPTION": "Ransomware",
    "RANSOMWARE_ENCRYPTION": "Ransomware"
}

class MitreContextAnalyzer:
    """
    Enriches detected security events with MITRE ATT&CK Enterprise Matrix context.
    Maintains a decoupled mapping configuration between ML threat classes and ATT&CK techniques.
    """

    def __init__(self, mapping_path: str = DEFAULT_MAPPING_PATH):
        self.mapping_path = mapping_path
        self.mappings: Dict[str, Dict[str, Any]] = self._load_mappings()

    def _load_mappings(self) -> Dict[str, Dict[str, Any]]:
        """Loads and parses the MITRE ATT&CK mapping JSON file."""
        if not os.path.exists(self.mapping_path):
            logger.warning(f"MITRE mapping file not found at '{self.mapping_path}'. Initializing empty catalog.")
            return {}

        try:
            with open(self.mapping_path, "r", encoding="utf-8") as f:
                mappings = json.load(f)
            logger.info(f"Loaded {len(mappings)} MITRE ATT&CK technique mappings from '{self.mapping_path}'.")
            return mappings
        except Exception as e:
            logger.error(f"Failed to load MITRE mappings from '{self.mapping_path}': {e}")
            return {}

    def normalize_attack_type(self, attack_type: str) -> str:
        """Normalizes case and aliases to the canonical attack type key."""
        cleaned = attack_type.strip()
        upper_key = cleaned.upper()
        if upper_key in ATTACK_ALIASES:
            return ATTACK_ALIASES[upper_key]
        return cleaned

    def enrich_threat(self, attack_type: str, prediction: str = "Malicious") -> Optional[Dict[str, Any]]:
        """
        Enriches a classified event with MITRE ATT&CK context.
        
        Args:
            attack_type: The attack classification from the ML engine (e.g., 'DoS', 'PortScan').
            prediction: 'Malicious' or 'Benign'. If Benign, returns None.

        Returns:
            Dict containing MITRE context (tactic, technique_id, technique_name, description),
            or None if the event is benign.
        """
        if prediction != "Malicious":
            return None

        canonical_type = self.normalize_attack_type(attack_type)
        if canonical_type.upper() == "BENIGN":
            return None

        # Exact match in catalog
        if canonical_type in self.mappings:
            entry = self.mappings[canonical_type].copy()
            entry["mapping_confidence"] = "DETERMINISTIC_MAPPING"
            return entry

        # Fallback for unrecognized malicious category
        logger.warning(f"No specific MITRE technique mapped for attack category '{attack_type}'. Using fallback.")
        return {
            "attack_type": attack_type,
            "tactic": "Unknown",
            "tactic_id": "TA_UNKNOWN",
            "technique_id": "T_UNKNOWN",
            "technique_name": "Unmapped Technique",
            "sub_technique": None,
            "severity": "MEDIUM",
            "description": f"Adversary activity classified as '{attack_type}', but not yet cataloged with a specific MITRE ATT&CK technique.",
            "mitre_url": "https://attack.mitre.org/",
            "mapping_confidence": "FALLBACK"
        }

    def get_all_mappings(self) -> Dict[str, Dict[str, Any]]:
        """Returns the full catalog of supported MITRE ATT&CK mappings."""
        return self.mappings

    def get_mapping(self, category: str) -> Optional[Dict[str, Any]]:
        """Returns MITRE details for a specific canonical or aliased attack category."""
        canonical = self.normalize_attack_type(category)
        return self.mappings.get(canonical)

# Singleton global instance
_mitre_analyzer_instance: Optional[MitreContextAnalyzer] = None

def get_mitre_analyzer(mapping_path: str = DEFAULT_MAPPING_PATH) -> MitreContextAnalyzer:
    """Returns a singleton instance of the MitreContextAnalyzer."""
    global _mitre_analyzer_instance
    if _mitre_analyzer_instance is None:
        _mitre_analyzer_instance = MitreContextAnalyzer(mapping_path=mapping_path)
    return _mitre_analyzer_instance
