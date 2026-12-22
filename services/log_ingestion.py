"""
Simulated Real-Time Log Ingestion Service (Demonstration Only)
----------------------------------------------------------------
Provides a lightweight, Kafka-free simulated log stream that periodically
feeds realistic network flow telemetry into the existing AI-SOC analysis pipeline:

Simulated Log Source -> Log Collector -> Normalization -> Threat Detection (XGBoost)
-> MITRE -> Risk Score -> Business Impact -> Response Simulation -> Decision Engine
-> MongoDB -> React Dashboard

SAFETY & INTEGRITY GUARANTEES:
- Strictly for demonstration only (no external message brokers / no Kafka).
- Never fabricates ML probabilities or predictions.
- Every event passes through the actual trained XGBoost model via the
  production `analyze_security_log` pipeline.
"""

import asyncio
import json
import os
import random
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from backend.schemas.api_schemas import LogAnalysisRequest
from src.common.logger import get_logger

logger = get_logger("SimulatedLogIngestion")

DEFAULT_SAMPLES_PATH = os.path.join("data", "samples", "sample_events.json")

# Realistic demo network topology IPs (matching enterprise asset catalog where applicable)
DEMO_SOURCE_IPS = [
    "185.220.101.42",
    "45.155.205.91",
    "172.16.0.14",
    "103.42.19.88",
    "10.0.0.25",
    "198.51.100.77",
]

DEMO_DESTINATION_ASSETS = [
    {"ip": "192.168.10.50", "port": 5432, "protocol": "TCP"},   # Core Database
    {"ip": "10.0.1.15", "port": 443, "protocol": "TCP"},        # Customer API Gateway
    {"ip": "10.0.2.30", "port": 22, "protocol": "TCP"},         # Auth / Bastion Server
    {"ip": "192.168.50.10", "port": 80, "protocol": "TCP"},     # Internal Web Portal
]


class SimulatedLogSource:
    """Loads authentic CICIDS2017 feature vectors and generates telemetry events."""

    def __init__(self, samples_path: str = DEFAULT_SAMPLES_PATH):
        self.samples_path = samples_path
        self._samples: List[Dict[str, Any]] = []
        self._cursor: int = 0
        self._load_samples()

    def _load_samples(self):
        if not os.path.exists(self.samples_path):
            logger.warning(f"Sample events file not found at '{self.samples_path}'.")
            return
        try:
            with open(self.samples_path, "r", encoding="utf-8") as f:
                raw_events = json.load(f)
            for ev in raw_events:
                features = {k: v for k, v in ev.items() if k != "Label"}
                if features:
                    self._samples.append(features)
            logger.info(f"SimulatedLogSource loaded {len(self._samples)} authentic telemetry templates.")
        except Exception as e:
            logger.error(f"Failed to load sample events: {e}")

    def next_event(self) -> LogAnalysisRequest:
        """Produces the next LogAnalysisRequest without fabricating any ML outputs."""
        if not self._samples:
            raise RuntimeError("No sample telemetry templates available for simulated log source.")

        features = self._samples[self._cursor % len(self._samples)].copy()
        self._cursor += 1

        dst = random.choice(DEMO_DESTINATION_ASSETS)
        src_ip = random.choice(DEMO_SOURCE_IPS)
        dst_port = int(features.get("Destination Port", dst["port"]))

        return LogAnalysisRequest(
            event_id=f"SIM-{uuid.uuid4().hex[:10]}",
            source_ip=src_ip,
            destination_ip=dst["ip"],
            source_port=random.randint(1024, 65535),
            destination_port=dst_port,
            protocol=dst["protocol"],
            features=features,
            threshold=0.50,
        )


class SimulatedLogCollector:
    """
    Periodically pulls events from SimulatedLogSource and feeds them into
    the live AI-SOC analysis pipeline (analyze_security_log).
    """

    def __init__(self, samples_path: str = DEFAULT_SAMPLES_PATH):
        self.source = SimulatedLogSource(samples_path=samples_path)
        self._running: bool = False
        self._task: Optional[asyncio.Task] = None
        self._interval_seconds: float = 5.0
        self._events_processed: int = 0
        self._started_at: Optional[str] = None
        self._last_event: Optional[Dict[str, Any]] = None
        self._last_error: Optional[str] = None

    async def ingest_once(self) -> Dict[str, Any]:
        """Collects a single simulated event and runs it through the full AI-SOC pipeline."""
        from backend.routers.logs import analyze_security_log

        req = self.source.next_event()
        result = await analyze_security_log(req)

        self._events_processed += 1
        summary = {
            "event_id": result.event_id,
            "timestamp": result.timestamp,
            "prediction": result.prediction,
            "attack_category": result.attack_category,
            "attack_probability": result.attack_probability,
            "severity": result.severity,
            "risk_score": result.risk_score,
            "priority_tier": result.priority_tier,
            "approval_status": result.approval_status,
            "persisted": result.persisted,
            "model_version": result.model_version,
        }
        self._last_event = summary
        self._last_error = None
        return summary

    async def _stream_loop(self):
        logger.info(f"Simulated log ingestion stream started (interval={self._interval_seconds}s).")
        try:
            while self._running:
                try:
                    await self.ingest_once()
                except asyncio.CancelledError:
                    raise
                except Exception as e:
                    self._last_error = str(e)
                    logger.error(f"Error in simulated log ingestion loop: {e}")

                await asyncio.sleep(self._interval_seconds)
        except asyncio.CancelledError:
            logger.info("Simulated log ingestion stream cancelled.")
        finally:
            self._running = False

    def start(self, interval_seconds: float = 5.0) -> Dict[str, Any]:
        """Starts the background simulated log stream if not already running."""
        interval_seconds = max(1.0, min(60.0, float(interval_seconds)))
        self._interval_seconds = interval_seconds

        if self._running and self._task and not self._task.done():
            return self.status()

        self._running = True
        self._started_at = datetime.now(timezone.utc).isoformat()
        self._last_error = None
        loop = asyncio.get_running_loop()
        self._task = loop.create_task(self._stream_loop())
        return self.status()

    async def stop(self) -> Dict[str, Any]:
        """Stops the background simulated log stream cleanly."""
        self._running = False
        if self._task and not self._task.done():
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
        self._task = None
        logger.info("Simulated log ingestion stream stopped.")
        return self.status()

    def status(self) -> Dict[str, Any]:
        """Returns current ingestion stream telemetry and control state."""
        return {
            "running": self._running,
            "mode": "SIMULATED_DEMO_STREAM",
            "broker": "none (in-process asyncio collector)",
            "interval_seconds": self._interval_seconds,
            "events_processed": self._events_processed,
            "started_at": self._started_at,
            "last_event": self._last_event,
            "last_error": self._last_error,
        }


_collector_instance: Optional[SimulatedLogCollector] = None


def get_log_collector() -> SimulatedLogCollector:
    """Returns the singleton SimulatedLogCollector instance."""
    global _collector_instance
    if _collector_instance is None:
        _collector_instance = SimulatedLogCollector()
    return _collector_instance
