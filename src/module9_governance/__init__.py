"""
Module 9: Human-in-the-Loop Governance & Approval Workflow
-----------------------------------------------------------
Package wrapper re-exporting governance rules, approval gates, and decision recording.
"""
from services.governance import (
    ApprovalPolicy,
    AnalystDecisionRecord,
    GovernanceEngine,
    get_governance_engine
)

__all__ = [
    "ApprovalPolicy",
    "AnalystDecisionRecord",
    "GovernanceEngine",
    "get_governance_engine"
]
